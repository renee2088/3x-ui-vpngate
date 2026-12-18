package vpngate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// ProbeNodeFunc 可替换的节点探测函数（便于在测试中模拟探测结果）
type ProbeNodeFunc func(ctx context.Context, node Node) (latencyMS int, err error)

// Manager 是 VPNGate 网关的统一核心控制器，协调节点订阅、并发探测、OpenVPN 隧道、
// 策略路由、本地代理网关、IP 归属分析、健康监控与故障自动切换。
type Manager struct {
	dataDir string

	mu                  sync.RWMutex
	cfg                 Config
	state               State
	nodes               []Node
	blacklist           map[string]BlacklistEntry
	logs                []LogEntry
	activeCmd           *exec.Cmd
	activeNodeID        string
	connectAttemptSeq   int64
	connectCancel       context.CancelFunc
	consecutiveFailures int
	lastFailNodeID      string

	// 并发任务锁与探测槽位管理
	maintMu     sync.Mutex
	maintActive atomic.Bool
	slotMu      sync.Mutex
	usedSlots   map[int]bool

	// 组件实例
	proxySrv   *ProxyServer
	ipIntel    *IPIntelEngine
	ovpnRunner *OpenVPNRunner

	// 可替换钩子（默认使用生产实现，仅测试注入自定义探针时 customProbe 为 true）
	probeFunc   ProbeNodeFunc
	customProbe bool

	// 守护协程生命周期与心跳
	started                atomic.Bool
	stopOnce               sync.Once
	stopCh                 chan struct{}
	serverStartedAt        time.Time
	lastCollectorHeartbeat atomic.Int64
	lastCheckerHeartbeat   atomic.Int64
	lastPingerHeartbeat    atomic.Int64
	ipEnrichWakeCh         chan struct{}
}

// NewManager 创建 VPNGate 管理器实例（尚未启动后台监听与守护协程，需调用 Start）
func NewManager(dataDir string) *Manager {
	if strings.TrimSpace(dataDir) == "" {
		if envDir := strings.TrimSpace(os.Getenv("VPNGATE_DATA_DIR")); envDir != "" {
			dataDir = envDir
		} else {
			dataDir = filepath.Join(".", "vpngate_data")
		}
	}
	_ = os.MkdirAll(dataDir, 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "logs"), 0o755)

	stopCh := make(chan struct{})
	supported, notice := PlatformSupported()
	m := &Manager{
		dataDir:         dataDir,
		cfg:             DefaultConfig(),
		blacklist:       make(map[string]BlacklistEntry),
		logs:            make([]LogEntry, 0, MaxLogEntries),
		usedSlots:       make(map[int]bool),
		stopCh:          stopCh,
		serverStartedAt: time.Now(),
		ipEnrichWakeCh:  make(chan struct{}, 1),
	}
	m.ipIntel = NewIPIntelEngine(dataDir, stopCh)
	m.ovpnRunner = NewOpenVPNRunner(dataDir)
	m.probeFunc = m.defaultProbeCandidate

	m.loadPersistedData()
	m.state = State{
		Enabled:           m.cfg.Enabled,
		APIURL:            DefaultAPIURL,
		MirrorURL:         DefaultMirrorCSVURL,
		ScanPhase:         "idle",
		ScanMessage:       "等待初始化节点列表",
		LastFetchStatus:   "idle",
		LastCheckMessage:  "VPNGate 网关已就绪",
		LocalProxy:        m.formatLocalProxyURL(m.cfg.ProxyHost, m.cfg.ProxyPort),
		LocalProxyHost:    m.cfg.ProxyHost,
		LocalProxyPort:    m.cfg.ProxyPort,
		ProxyAuthEnabled:  m.cfg.ProxyUser != "" && m.cfg.ProxyPass != "",
		ProxyIP:           "-",
		ActiveNodeLatency: "未连接",
		TotalNodes:        len(m.nodes),
		ValidNodes:        countAvailableNodes(m.nodes),
		BlacklistedNodes:  len(m.blacklist),
		Revision:          1,
		PlatformSupported: supported,
		PlatformNotice:    notice,
	}
	return m
}

// SetProbeFunc 允许测试注入自定义的节点探测逻辑
func (m *Manager) SetProbeFunc(fn ProbeNodeFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		m.probeFunc = m.defaultProbeCandidate
		m.customProbe = false
	} else {
		m.probeFunc = fn
		m.customProbe = true
	}
}

// Start 启动本地代理网关监听和全部后台守护协程
func (m *Manager) Start() error {
	if !m.started.CompareAndSwap(false, true) {
		return nil
	}
	m.log("INFO", "System", "正在启动 VPNGate 节点管理与本地代理网关...")

	// 1. 启动本地 HTTP/HTTPS/SOCKS5 代理监听（若首选端口被占用则自动顺延寻找可用端口）
	if err := m.startOrRestartProxyWithFallback(m.cfg); err != nil {
		m.log("ERROR", "Proxy", fmt.Sprintf("本地代理启动失败: %v", err))
		m.mu.Lock()
		m.state.ProxyRunning = false
		m.state.ProxyError = err.Error()
		m.state.Revision++
		m.mu.Unlock()
	}

	// 2. 若本地尚无节点，先同步载入内置离线快照，让界面秒开即有数据
	if len(m.GetNodes(false)) == 0 {
		if csvText, metaText, err := ReadEmbeddedMirrorSnapshot(); err == nil {
			if rows, err := ParseAndValidateSnapshot(csvText, 0); err == nil {
				m.applyFetchedRows(rows, "内置离线快照", metaText)
			}
		}
	}

	// 3. 启动后台守护协程
	go m.collectorLoop()
	go m.ipEnrichmentLoop()
	go m.proxyCheckerLoop()
	go m.activePingerLoop()

	m.triggerIPEnrichment()
	return nil
}

// Stop 优雅关闭代理网关、OpenVPN 隧道、策略路由与后台守护协程
func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.cancelPendingConnect()
		m.stopActiveOpenVPN()
		m.ovpnRunner.StopAll()
		m.mu.Lock()
		ps := m.proxySrv
		m.proxySrv = nil
		m.state.ProxyRunning = false
		m.mu.Unlock()
		if ps != nil {
			ps.Stop()
		}
		m.log("INFO", "System", "VPNGate 网关已停止并清理策略路由")
	})
}

// ProxyServerInstance 返回当前的本地代理服务实例（便于单元测试）
func (m *Manager) ProxyServerInstance() *ProxyServer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.proxySrv
}

// GetConfig 返回当前配置副本
func (m *Manager) GetConfig() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.cfg
	cp.FavoriteNodeIDs = append([]string(nil), m.cfg.FavoriteNodeIDs...)
	cp.DiscoveryCountries = append([]string(nil), m.cfg.DiscoveryCountries...)
	return cp
}

// GetState 返回当前运行状态快照
func (m *Manager) GetState() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.state
	st.Enabled = m.cfg.Enabled
	st.LocalProxy = m.formatLocalProxyURL(m.cfg.ProxyHost, m.cfg.ProxyPort)
	st.LocalProxyHost = m.cfg.ProxyHost
	st.LocalProxyPort = m.cfg.ProxyPort
	st.ProxyAuthEnabled = m.cfg.ProxyUser != "" && m.cfg.ProxyPass != ""
	if m.proxySrv != nil {
		st.ProxyRunning = m.proxySrv.IsRunning()
	}
	st.TotalNodes = len(m.nodes)
	st.ValidNodes = countAvailableNodes(m.nodes)
	st.BlacklistedNodes = len(m.blacklist)
	return st
}

// GetNodes 返回按可用性、国家分组及延迟排序后的节点列表
func (m *Manager) GetNodes(includeConfig bool) []Node {
	m.mu.RLock()
	favSet := make(map[string]struct{}, len(m.cfg.FavoriteNodeIDs))
	for _, id := range m.cfg.FavoriteNodeIDs {
		favSet[id] = struct{}{}
	}
	activeID := m.activeNodeID
	list := make([]Node, len(m.nodes))
	for i, n := range m.nodes {
		cp := n
		cp.Active = activeID != "" && cp.ID == activeID
		_, cp.Favorite = favSet[cp.ID]
		if !includeConfig {
			cp.ConfigText = ""
		}
		if len(n.IPTypeSources) > 0 {
			cp.IPTypeSources = append([]string(nil), n.IPTypeSources...)
		} else {
			cp.IPTypeSources = []string{}
		}
		list[i] = cp
	}
	m.mu.RUnlock()

	sortAllNodes(list)
	return list
}

// GetSnapshot 返回节点、状态与配置的聚合视图
func (m *Manager) GetSnapshot() NodesSnapshot {
	nodes := m.GetNodes(false)
	state := m.GetState()
	cfg := m.GetConfig()
	return NodesSnapshot{
		Nodes:    nodes,
		State:    state,
		Config:   cfg,
		Revision: state.Revision,
	}
}

// GetNodeConfig 获取指定节点的规范化 OpenVPN 配置文件名和内容（用于下载 .ovpn）
func (m *Manager) GetNodeConfig(nodeID string) (string, string, error) {
	nodeID = strings.TrimSpace(nodeID)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.nodes {
		if n.ID == nodeID || n.ConfigFile == nodeID {
			if n.ConfigText == "" {
				return "", "", errors.New("该节点暂无 OpenVPN 配置内容")
			}
			fname := n.ConfigFile
			if fname == "" {
				fname = SafeFileName(n.ID) + ".ovpn"
			}
			return fname, n.ConfigText, nil
		}
	}
	return "", "", errors.New("未找到指定节点")
}

// GetLogs 返回最近的结构化运行日志
func (m *Manager) GetLogs() []LogEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]LogEntry, len(m.logs))
	copy(out, m.logs)
	return out
}

// UpdateConfig 校验并持久化配置更新，热更新本地代理与路由策略
func (m *Manager) UpdateConfig(next Config) (string, error) {
	if next.ProxyHost == "" {
		next.ProxyHost = DefaultProxyHost
	}
	if !ValidRemoteHost(next.ProxyHost) && next.ProxyHost != "0.0.0.0" && next.ProxyHost != "::" {
		return "", errors.New("代理监听地址格式无效")
	}
	if next.ProxyPort < 1024 || next.ProxyPort > 65535 {
		return "", errors.New("本地代理端口范围必须在 1024 至 65535 之间")
	}
	if (next.ProxyUser == "") != (next.ProxyPass == "") {
		return "", errors.New("本地代理认证用户名与密码必须同时填写或同时留空")
	}
	if next.RoutingMode == "" {
		next.RoutingMode = "auto"
	}
	switch next.RoutingMode {
	case "auto", "fixed_ip", "fixed_region", "favorites":
	default:
		return "", errors.New("无效的出站路由模式")
	}
	if next.RoutingIPType == "" {
		next.RoutingIPType = "all"
	}
	switch next.RoutingIPType {
	case "all", "residential", "hosting":
	default:
		return "", errors.New("无效的 IP 类型过滤选项")
	}
	if next.RoutingMode == "fixed_region" && strings.TrimSpace(next.ForceCountry) == "" {
		return "", errors.New("启用固定地区模式前，请先指定要锁定的国家")
	}
	if next.RoutingMode == "fixed_ip" {
		m.mu.RLock()
		curActive := m.activeNodeID
		curFixed := m.cfg.FixedNodeID
		m.mu.RUnlock()
		if strings.TrimSpace(next.FixedNodeID) == "" {
			next.FixedNodeID = firstNonEmpty(curActive, curFixed)
		}
		if strings.TrimSpace(next.FixedNodeID) == "" {
			return "", errors.New("启用固定 IP 模式前，请先连接或选择一个要锁定的节点")
		}
	}
	if next.RouteTable <= 0 || next.RouteTable > 252 {
		next.RouteTable = DefaultRouteTable
	}
	if next.RoutePriority <= 0 || next.RoutePriority > 32765 {
		next.RoutePriority = DefaultRoutePriority
	}
	if next.ProbeWorkers < 1 {
		next.ProbeWorkers = DefaultProbeWorkers
	} else if next.ProbeWorkers > 16 {
		next.ProbeWorkers = 16
	}
	if next.APISourceDeadlineSec < 3 {
		next.APISourceDeadlineSec = DefaultAPISourceDeadlineSec
	} else if next.APISourceDeadlineSec > 60 {
		next.APISourceDeadlineSec = 60
	}
	if strings.TrimSpace(next.TunDNS) == "" {
		next.TunDNS = DefaultTunDNS
	}
	if strings.TrimSpace(next.XrayOutboundTag) == "" {
		next.XrayOutboundTag = DefaultXrayOutboundTag
	}
	next.DiscoveryCountries = normalizeCountryCodes(next.DiscoveryCountries)

	m.mu.Lock()
	prev := m.cfg
	if next.FavoriteNodeIDs == nil {
		next.FavoriteNodeIDs = prev.FavoriteNodeIDs
	}
	m.cfg = next
	m.state.Enabled = next.Enabled
	m.state.LocalProxy = m.formatLocalProxyURL(next.ProxyHost, next.ProxyPort)
	m.state.LocalProxyHost = next.ProxyHost
	m.state.LocalProxyPort = next.ProxyPort
	m.state.ProxyAuthEnabled = next.ProxyUser != "" && next.ProxyPass != ""
	m.state.Revision++
	m.saveConfigLocked()
	m.mu.Unlock()

	// 若监听地址或端口变动，平滑重启本地代理服务；否则仅热更新认证和 DNS
	if prev.ProxyHost != next.ProxyHost || prev.ProxyPort != next.ProxyPort {
		if err := m.startOrRestartProxy(next); err != nil {
			// 回滚监听配置避免服务不可用
			m.mu.Lock()
			m.cfg.ProxyHost = prev.ProxyHost
			m.cfg.ProxyPort = prev.ProxyPort
			m.saveConfigLocked()
			m.mu.Unlock()
			_ = m.startOrRestartProxy(prev)
			return "", fmt.Errorf("切换代理端口失败，已回滚原监听端口: %w", err)
		}
		m.log("INFO", "Proxy", fmt.Sprintf("本地代理监听已切换至 %s:%d", next.ProxyHost, next.ProxyPort))
	} else if ps := m.ProxyServerInstance(); ps != nil {
		ps.UpdateRuntimeConfig(next.ProxyUser, next.ProxyPass, next.TunDNS)
	}

	// 若被关闭，立即断开隧道
	if !next.Enabled {
		_ = m.Disconnect()
		return "配置已保存，VPNGate 自动维护已关闭", nil
	}

	// 校验当前活跃节点是否满足新路由策略
	policyMsg := m.enforceActiveNodeAllowedByRouting("路由配置已更新")
	if policyMsg != "" {
		return policyMsg, nil
	}
	return "配置更新成功，已即时生效", nil
}

// ToggleFavorite 收藏或取消收藏指定节点
func (m *Manager) ToggleFavorite(nodeID string) ([]string, string, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, "", errors.New("节点 ID 不能为空")
	}

	m.mu.Lock()
	favs := append([]string(nil), m.cfg.FavoriteNodeIDs...)
	idx := slices.Index(favs, nodeID)
	if idx >= 0 {
		favs = append(favs[:idx], favs[idx+1:]...)
	} else {
		favs = append(favs, nodeID)
	}
	m.cfg.FavoriteNodeIDs = favs
	routingMode := m.cfg.RoutingMode
	m.state.Revision++
	m.saveConfigLocked()
	m.mu.Unlock()

	msg := ""
	if routingMode == "favorites" {
		msg = m.enforceActiveNodeAllowedByRouting("收藏列表已更新")
	}
	return favs, msg, nil
}

// RefreshNodes 保存订阅国家范围并在后台异步刷新节点池与测速
func (m *Manager) RefreshNodes(discoveryCountries []string, updateCountries bool) (string, bool, []string) {
	m.mu.Lock()
	if updateCountries {
		m.cfg.DiscoveryCountries = normalizeCountryCodes(discoveryCountries)
		m.saveConfigLocked()
	}
	countries := append([]string(nil), m.cfg.DiscoveryCountries...)
	m.mu.Unlock()

	if m.maintActive.Load() {
		return "节点同步与测速任务正在后台运行中，订阅范围已保存并将在下轮生效", true, countries
	}
	go m.MaintainValidNodes(true)
	return "已在后台启动节点订阅同步与并发探测流程", true, countries
}

// FetchCandidates 从官方 API -> GitHub 镜像 -> 本地缓存 -> 内置离线快照多级容错拉取节点列表
func (m *Manager) FetchCandidates(ctx context.Context) ([]Node, string, error) {
	cfg := m.GetConfig()
	deadline := time.Duration(cfg.APISourceDeadlineSec) * time.Second
	if deadline < 3*time.Second {
		deadline = 10 * time.Second
	}

	sources := []struct {
		name    string
		url     string
		metaURL string
	}{
		{"官方 API", DefaultAPIURL, ""},
		{"GitHub 备用镜像", DefaultMirrorCSVURL, DefaultMirrorMetaURL},
	}

	var fetchedCSV, fetchedMeta, sourceName string
	var lastErr error

	for _, src := range sources {
		reqCtx, cancel := context.WithTimeout(ctx, deadline)
		body, err := m.fetchText(reqCtx, src.url, cfg.UpstreamProxy)
		cancel()
		if err != nil {
			lastErr = err
			m.log("WARNING", "Fetcher", fmt.Sprintf("从 %s 拉取失败: %v", src.name, err))
			continue
		}
		if _, err := ParseAndValidateSnapshot(body, 1); err != nil {
			lastErr = err
			m.log("WARNING", "Fetcher", fmt.Sprintf("%s 返回内容校验失败: %v", src.name, err))
			continue
		}
		fetchedCSV = body
		sourceName = src.name
		if src.metaURL != "" {
			metaCtx, metaCancel := context.WithTimeout(ctx, 5*time.Second)
			if metaBody, mErr := m.fetchText(metaCtx, src.metaURL, cfg.UpstreamProxy); mErr == nil {
				fetchedMeta = metaBody
			}
			metaCancel()
		}
		// 缓存最新成功快照到本地
		_ = writeFileAtomic(filepath.Join(m.dataDir, "vpngate_snapshot.csv"), []byte(body), 0o600)
		break
	}

	if fetchedCSV == "" {
		// 尝试本地缓存快照
		if raw, err := os.ReadFile(filepath.Join(m.dataDir, "vpngate_snapshot.csv")); err == nil {
			if _, pErr := ParseAndValidateSnapshot(string(raw), 1); pErr == nil {
				fetchedCSV = string(raw)
				sourceName = "本地缓存快照"
			}
		}
	}

	if fetchedCSV == "" {
		// 最后兜底内置离线快照
		if csvText, metaText, err := ReadEmbeddedMirrorSnapshot(); err == nil {
			fetchedCSV = csvText
			fetchedMeta = metaText
			sourceName = "内置离线快照"
		}
	}

	if fetchedCSV == "" {
		if lastErr == nil {
			lastErr = errors.New("所有 VPNGate 节点源均不可用")
		}
		code, diag := DiagnoseAPIFailure(DefaultAPIURL)
		m.log("ERROR", "Fetcher", fmt.Sprintf("[错误代码 %d] %s", code, diag))
		return nil, "", lastErr
	}

	rows, err := ParseAndValidateSnapshot(fetchedCSV, 0)
	if err != nil {
		return nil, sourceName, err
	}
	nodes := m.applyFetchedRows(rows, sourceName, fetchedMeta)
	return nodes, sourceName, nil
}

func (m *Manager) applyFetchedRows(rows []map[string]string, sourceName string, metaJSON string) []Node {
	m.mu.Lock()
	defer m.mu.Unlock()

	existingByID := make(map[string]Node, len(m.nodes))
	for _, n := range m.nodes {
		existingByID[n.ID] = n
	}

	countriesFilter := make(map[string]struct{}, len(m.cfg.DiscoveryCountries))
	for _, c := range m.cfg.DiscoveryCountries {
		countriesFilter[strings.ToUpper(c)] = struct{}{}
	}

	ipCache := m.ipIntel.LoadCache()
	seenIDs := make(map[string]struct{}, len(rows))
	nextNodes := make([]Node, 0, len(rows))

	for _, row := range rows {
		cs := strings.ToUpper(strings.TrimSpace(row["CountryShort"]))
		if len(countriesFilter) > 0 {
			if _, ok := countriesFilter[cs]; !ok {
				continue
			}
		}
		cfgText := row["_canonical_config"]
		ip := strings.TrimSpace(row["IP"])
		hostName := strings.TrimSpace(row["HostName"])
		remoteHost, remotePort, proto := ParseRemote(cfgText, ip)
		nodeID := fmt.Sprintf("%s_%s_%d", SafeFileName(hostName), SafeFileName(remoteHost), remotePort)
		if _, dup := seenIDs[nodeID]; dup {
			continue
		}
		seenIDs[nodeID] = struct{}{}

		score, _ := strconv.ParseInt(strings.TrimSpace(row["Score"]), 10, 64)
		pingVal, _ := strconv.Atoi(strings.TrimSpace(row["Ping"]))
		speedVal, _ := strconv.ParseInt(strings.TrimSpace(row["Speed"]), 10, 64)
		sessions, _ := strconv.Atoi(strings.TrimSpace(row["NumVpnSessions"]))
		countryLong := strings.TrimSpace(row["CountryLong"])

		node := Node{
			ID:           nodeID,
			HostName:     hostName,
			IP:           ip,
			RemoteHost:   remoteHost,
			RemotePort:   remotePort,
			Proto:        proto,
			Score:        score,
			Ping:         pingVal,
			Speed:        speedVal,
			CountryLong:  countryLong,
			CountryShort: cs,
			CountryCN:    TranslateCountry(countryLong),
			Sessions:     sessions,
			ProbeStatus:  "pending",
			IPType:       "unknown",
			Quality:      "normal",
			IPTypeSources: []string{},
			ConfigFile:   SafeFileName(nodeID) + ".ovpn",
			ConfigText:   cfgText,
		}

		// 继承已有探测结果与 IP 归属缓存
		if prev, ok := existingByID[nodeID]; ok {
			node.ProbeStatus = prev.ProbeStatus
			node.ProbeError = prev.ProbeError
			node.LatencyMS = prev.LatencyMS
			node.LastTestedAt = prev.LastTestedAt
			node.Owner = prev.Owner
			node.ASN = prev.ASN
			node.ASName = prev.ASName
			node.Location = prev.Location
			node.GeoCountryShort = prev.GeoCountryShort
			node.IPType = prev.IPType
			node.Quality = prev.Quality
			node.IsProxy = prev.IsProxy
			node.IsHosting = prev.IsHosting
			node.IsMobile = prev.IsMobile
			node.IPTypeReason = prev.IPTypeReason
			node.IPTypeConfidence = prev.IPTypeConfidence
			node.IPTypeSources = prev.IPTypeSources
		}
		if pubIP := PublicIP(firstNonEmpty(node.IP, node.RemoteHost)); pubIP != "" {
			if entry, ok := ipCache[pubIP]; ok {
				applyIPCacheEntry(&node, entry)
			}
		}

		nextNodes = append(nextNodes, node)
	}

	// 确保当前活跃节点不会因订阅临时波动被直接抹除
	if m.activeNodeID != "" {
		if _, exists := seenIDs[m.activeNodeID]; !exists {
			if activePrev, ok := existingByID[m.activeNodeID]; ok {
				nextNodes = append(nextNodes, activePrev)
			}
		}
	}

	m.nodes = nextNodes
	m.state.LastFetchStatus = "ok"
	m.state.LastFetchSource = sourceName
	m.state.LastFetchAt = nowUnix()
	m.state.TotalNodes = len(nextNodes)
	m.state.ValidNodes = countAvailableNodes(nextNodes)
	m.state.MirrorFreshnessWarning = ""
	if metaJSON != "" {
		if ageSec, iso := ParseMirrorMetaFreshness(metaJSON); ageSec > 1800 {
			m.state.MirrorFreshnessWarning = fmt.Sprintf("当前节点来源（%s）快照生成于 %s，已超过 %.0f 分钟", sourceName, iso, ageSec/60)
		}
	}
	m.state.Revision++
	m.saveNodesLocked()
	m.triggerIPEnrichment()
	return append([]Node(nil), nextNodes...)
}

// MaintainValidNodes 执行一轮完整的节点订阅刷新 + 并发握手探测 + 首节点自动连接
func (m *Manager) MaintainValidNodes(force bool) string {
	if !m.maintMu.TryLock() {
		return "已有节点维护任务正在执行"
	}
	m.maintActive.Store(true)
	defer func() {
		m.maintActive.Store(false)
		m.maintMu.Unlock()
	}()

	m.setScanState("fetching", "正在获取 VPNGate 候选节点列表...")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	nodes, source, err := m.FetchCandidates(ctx)
	cancel()
	if err != nil {
		msg := fmt.Sprintf("拉取 VPNGate 节点失败: %v", err)
		m.setScanState("error", msg)
		m.log("ERROR", "Collector", msg)
		return msg
	}

	m.log("INFO", "Collector", fmt.Sprintf("已从 %s 载入 %d 个有效候选节点", source, len(nodes)))

	// 仅在支持 OpenVPN/TUN 的平台或注入了自定义探针时执行并发握手探测
	supported, _ := PlatformSupported()
	m.mu.RLock()
	customProbe := m.probeFunc != nil
	workers := m.cfg.ProbeWorkers
	m.mu.RUnlock()
	if !supported && !m.isCustomProbe() {
		msg := fmt.Sprintf("已从 %s 载入 %d 个节点（当前非 Linux TUN 环境，跳过 OpenVPN 握手探测）", source, len(nodes))
		m.setScanState("ready", msg)
		return msg
	}
	if !customProbe {
		return "无可用探测实现"
	}

	// 过滤黑名单中的节点并按优先度排序
	m.purgeExpiredBlacklist()
	toProbe := make([]string, 0, len(nodes))
	m.mu.RLock()
	for _, n := range nodes {
		if !force && n.ProbeStatus == "available" && nowUnix()-n.LastTestedAt < 600 {
			continue
		}
		if _, blocked := m.blacklist[n.ID]; blocked && !force {
			continue
		}
		toProbe = append(toProbe, n.ID)
	}
	m.mu.RUnlock()

	if len(toProbe) > 0 {
		m.setScanState("probing", fmt.Sprintf("正在并发探测 %d 个候选节点（并发数 %d）...", len(toProbe), workers))
		m.probeNodeBatch(toProbe, workers)
	}

	validCount := countAvailableNodes(m.GetNodes(false))
	msg := fmt.Sprintf("本轮维护完成：共 %d 个节点，其中 %d 个检测可用", len(nodes), validCount)
	m.setScanState("ready", msg)
	m.log("INFO", "Collector", msg)

	// 若尚未连接且开启了自动连接，自动选择最佳可用节点建立隧道
	cfg := m.GetConfig()
	if cfg.Enabled && cfg.AutoConnect && cfg.ConnectionEnabled && !m.IsActiveTunnelRunning() && validCount > 0 {
		if best := m.selectBestCandidate(""); best != nil {
			go func(id string) {
				if _, err := m.ConnectNode(id, true); err != nil {
					m.log("WARNING", "AutoConnect", fmt.Sprintf("自动连接节点 %s 失败: %v", id, err))
				}
			}(best.ID)
		}
	}

	return msg
}

// TestNode 对单个指定节点执行即时复测
func (m *Manager) TestNode(nodeID string) (*Node, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, errors.New("节点 ID 不能为空")
	}
	if !m.maintMu.TryLock() {
		return nil, errors.New("当前已有节点维护或探测任务在运行，请稍后重试")
	}
	m.maintActive.Store(true)
	defer func() {
		m.maintActive.Store(false)
		m.maintMu.Unlock()
	}()

	results := m.probeNodeBatch([]string{nodeID}, 1)
	if len(results) == 0 {
		return nil, errors.New("未找到指定节点")
	}
	return &results[0], nil
}

// TestMultipleNodes 对指定的一批节点执行并发复测（上限 DefaultManualTestLimit）
func (m *Manager) TestMultipleNodes(nodeIDs []string) ([]Node, error) {
	cleaned := make([]string, 0, len(nodeIDs))
	seen := make(map[string]struct{}, len(nodeIDs))
	for _, id := range nodeIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleaned = append(cleaned, id)
	}
	if len(cleaned) == 0 {
		return nil, errors.New("请至少选择一个待测节点")
	}
	if len(cleaned) > DefaultManualTestLimit {
		return nil, fmt.Errorf("单次最多批量测试 %d 个节点", DefaultManualTestLimit)
	}
	if !m.maintMu.TryLock() {
		return nil, errors.New("当前已有节点维护或探测任务在运行，请稍后重试")
	}
	m.maintActive.Store(true)
	defer func() {
		m.maintActive.Store(false)
		m.maintMu.Unlock()
	}()

	workers := m.GetConfig().ProbeWorkers
	return m.probeNodeBatch(cleaned, workers), nil
}

func (m *Manager) probeNodeBatch(nodeIDs []string, workers int) []Node {
	if workers < 1 {
		workers = DefaultProbeWorkers
	}
	if workers > len(nodeIDs) {
		workers = len(nodeIDs)
	}

	jobs := make(chan string, len(nodeIDs))
	for _, id := range nodeIDs {
		jobs <- id
	}
	close(jobs)

	var resMu sync.Mutex
	results := make([]Node, 0, len(nodeIDs))
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				select {
				case <-m.stopCh:
					return
				default:
				}
				if updated, ok := m.probeSingleNode(id); ok {
					resMu.Lock()
					results = append(results, updated)
					resMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return results
}

func (m *Manager) probeSingleNode(nodeID string) (Node, bool) {
	m.mu.Lock()
	idx := -1
	var target Node
	for i := range m.nodes {
		if m.nodes[i].ID == nodeID {
			idx = i
			m.nodes[i].ProbeStatus = "testing"
			m.nodes[i].ProbeError = ""
			target = m.nodes[i]
			m.state.Revision++
			break
		}
	}
	probeFn := m.probeFunc
	m.mu.Unlock()
	if idx < 0 {
		return Node{}, false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	latency, err := probeFn(ctx, target)
	now := nowUnix()

	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.nodes {
		if m.nodes[i].ID != nodeID {
			continue
		}
		m.nodes[i].LastTestedAt = now
		if err == nil {
			m.nodes[i].ProbeStatus = "available"
			m.nodes[i].ProbeError = ""
			m.nodes[i].LatencyMS = latency
			delete(m.blacklist, nodeID)
		} else {
			m.nodes[i].ProbeStatus = "failed"
			m.nodes[i].ProbeError = err.Error()
			m.nodes[i].LatencyMS = 0
			m.blacklist[nodeID] = BlacklistEntry{
				NodeID:    nodeID,
				IP:        m.nodes[i].IP,
				Reason:    err.Error(),
				UpdatedAt: now,
				ExpiresAt: now + BlacklistTTLSeconds,
			}
		}
		m.state.ValidNodes = countAvailableNodes(m.nodes)
		m.state.BlacklistedNodes = len(m.blacklist)
		m.state.Revision++
		m.saveNodesLocked()
		m.saveBlacklistLocked()
		cp := m.nodes[i]
		cp.ConfigText = ""
		return cp, true
	}
	return Node{}, false
}

func (m *Manager) defaultProbeCandidate(ctx context.Context, node Node) (int, error) {
	slot := m.acquireTestSlot()
	defer m.releaseTestSlot(slot)
	dev := fmt.Sprintf("tun%d", slot)

	cfg := m.GetConfig()
	cmd, latency, _, err := m.ovpnRunner.StartAndWaitReady(ctx, node.ConfigText, dev, cfg.UpstreamProxy, 16*time.Second, nil)
	if cmd != nil {
		m.ovpnRunner.StopProcess(cmd)
	}
	if err != nil {
		return 0, err
	}
	// 尽量用物理网卡实测真实网络延迟，使排序更准确
	if tcpMS := MeasureTCPLatencyMS(node.RemoteHost, node.RemotePort, DetectPhysicalInterface()); tcpMS > 0 {
		return tcpMS, nil
	}
	return latency, nil
}

// ConnectNode 连接指定的 VPNGate 节点，建立 tun0 隧道与策略路由，并执行出口连通性自检
func (m *Manager) ConnectNode(nodeID string, automatic bool) (string, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return "", errors.New("节点 ID 不能为空")
	}

	supported, notice := PlatformSupported()
	if !supported && !m.isCustomProbe() {
		return "", errors.New(notice)
	}

	m.mu.Lock()
	var target *Node
	for i := range m.nodes {
		if m.nodes[i].ID == nodeID {
			cp := m.nodes[i]
			target = &cp
			break
		}
	}
	cfg := m.cfg
	prevActiveID := m.activeNodeID
	m.mu.Unlock()

	if target == nil {
		return "", errors.New("未找到指定的 VPNGate 节点")
	}
	if !automatic {
		if err := ValidateNodeAllowedByRouting(*target, cfg); err != nil {
			return "", err
		}
	}

	// 取消旧的挂起连接尝试并创建新令牌
	m.cancelPendingConnect()
	ctx, cancel := context.WithCancel(context.Background())

	m.mu.Lock()
	m.connectAttemptSeq++
	attemptSeq := m.connectAttemptSeq
	m.connectCancel = cancel
	m.cfg.ConnectionEnabled = true
	if !automatic && m.cfg.RoutingMode == "fixed_ip" {
		m.cfg.FixedNodeID = nodeID
	}
	m.saveConfigLocked()
	m.state.IsConnecting = true
	m.state.PendingNodeID = nodeID
	m.state.TunnelReady = false
	m.state.ProxyReady = false
	m.state.ProxyOK = false
	m.state.ProxyError = ""
	m.state.ScanMessage = fmt.Sprintf("正在连接节点 %s (%s)...", target.HostName, target.CountryCN)
	m.state.Revision++
	m.mu.Unlock()

	m.stopActiveOpenVPN()

	var cmd *exec.Cmd
	var latency int
	var err error
	if m.isCustomProbe() {
		latency, err = m.probeFunc(ctx, *target)
	} else {
		cmd, latency, _, err = m.ovpnRunner.StartAndWaitReady(
			ctx,
			target.ConfigText,
			DefaultTunInterface,
			cfg.UpstreamProxy,
			20*time.Second,
			func(stage string) {
				m.mu.Lock()
				if m.connectAttemptSeq == attemptSeq {
					m.state.ScanMessage = fmt.Sprintf("[%s] %s", target.HostName, stage)
					m.state.Revision++
				}
				m.mu.Unlock()
			},
		)
	}

	if err != nil {
		m.mu.Lock()
		if m.connectAttemptSeq == attemptSeq {
			m.state.IsConnecting = false
			m.state.PendingNodeID = ""
			m.state.ProxyError = err.Error()
			m.state.ScanMessage = "节点连接失败"
			m.state.Revision++
		}
		m.mu.Unlock()
		m.log("ERROR", "Connect", fmt.Sprintf("连接节点 %s 失败: %v", nodeID, err))
		if !automatic && prevActiveID != "" && prevActiveID != nodeID {
			go m.recoverPreviousNode(prevActiveID)
		}
		return "", err
	}

	// 建立 Linux 独立策略路由（不破坏 VPS 原有 SSH 与 Xray 入站路由）
	if !m.isCustomProbe() {
		if err := SetupPolicyRouting(DefaultTunInterface, cfg.RouteTable, cfg.RoutePriority); err != nil {
			m.ovpnRunner.StopProcess(cmd)
			m.mu.Lock()
			if m.connectAttemptSeq == attemptSeq {
				m.state.IsConnecting = false
				m.state.PendingNodeID = ""
				m.state.ProxyError = err.Error()
				m.state.Revision++
			}
			m.mu.Unlock()
			m.log("ERROR", "Routing", err.Error())
			return "", err
		}
	}

	// 确认期间未被新的连接请求或断开指令取消
	m.mu.Lock()
	if m.connectAttemptSeq != attemptSeq || ctx.Err() != nil {
		m.mu.Unlock()
		if cmd != nil {
			CleanupPolicyRouting(DefaultTunInterface, cfg.RouteTable, cfg.RoutePriority)
			m.ovpnRunner.StopProcess(cmd)
		}
		return "", errors.New("连接尝试已被取消")
	}
	m.activeCmd = cmd
	m.activeNodeID = nodeID
	m.consecutiveFailures = 0
	m.lastFailNodeID = ""
	m.state.ActiveOpenVPNNodeID = nodeID
	m.state.IsConnecting = false
	m.state.PendingNodeID = ""
	m.state.TunnelReady = true
	m.state.ProxyReady = true
	m.state.ProxyOK = true
	m.state.ProxyError = ""
	m.state.ActiveNodeLatencyMS = latency
	m.state.ActiveNodeLatency = fmt.Sprintf("%d ms", latency)
	m.state.LastCheckMessage = fmt.Sprintf("已连接到 %s (%s)", target.HostName, target.CountryCN)
	m.state.ScanMessage = m.state.LastCheckMessage
	for i := range m.nodes {
		if m.nodes[i].ID == nodeID {
			m.nodes[i].ProbeStatus = "available"
			m.nodes[i].LatencyMS = latency
			m.nodes[i].LastTestedAt = nowUnix()
			break
		}
	}
	m.state.Revision++
	m.mu.Unlock()

	m.log("INFO", "Connect", fmt.Sprintf("成功连接 VPNGate 节点 %s (%s / %s)，握手耗时 %d ms", target.HostName, target.CountryCN, target.IP, latency))

	// 异步触发出口 IP 实测，快速更新首页出口 IP 与归属信息
	go func() {
		res := m.CheckProxyHealth()
		m.applyProxyHealthResult(res)
	}()

	return fmt.Sprintf("已成功连接节点 %s (%s)", target.HostName, target.CountryCN), nil
}

// Disconnect 手动断开当前 VPNGate 隧道并清理策略路由
func (m *Manager) Disconnect() error {
	m.cancelPendingConnect()
	m.stopActiveOpenVPN()

	m.mu.Lock()
	m.cfg.ConnectionEnabled = false
	m.saveConfigLocked()
	m.consecutiveFailures = 0
	m.lastFailNodeID = ""
	m.state.ActiveOpenVPNNodeID = ""
	m.state.PendingNodeID = ""
	m.state.IsConnecting = false
	m.state.TunnelReady = false
	m.state.ProxyReady = false
	m.state.ProxyOK = false
	m.state.ProxyIP = "-"
	m.state.ProxyExitInfo = nil
	m.state.ProxyLatencyMS = 0
	m.state.ProxyError = ""
	m.state.ActiveNodeLatency = "未连接"
	m.state.ActiveNodeLatencyMS = 0
	m.state.LastCheckMessage = "已手动断开 VPNGate 连接"
	m.state.ScanMessage = "已断开连接"
	m.state.Revision++
	m.mu.Unlock()

	m.log("INFO", "Connect", "已手动断开 VPNGate 隧道连接")
	return nil
}

// CheckProxyHealth 通过本地代理网关实测真实公网出口 IP 与延迟，并补充出口 IP 归属信息
func (m *Manager) CheckProxyHealth() ProxyHealthResult {
	cfg := m.GetConfig()
	ps := m.ProxyServerInstance()
	if ps == nil || !ps.IsRunning() {
		return ProxyHealthResult{OK: false, IP: "-", Error: "本地代理网关未运行"}
	}

	proxyHost := cfg.ProxyHost
	if proxyHost == "0.0.0.0" || proxyHost == "" {
		proxyHost = "127.0.0.1"
	} else if proxyHost == "::" {
		proxyHost = "::1"
	}
	u := &url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(proxyHost, strconv.Itoa(ps.Port())),
	}
	if cfg.ProxyUser != "" && cfg.ProxyPass != "" {
		u.User = url.UserPassword(cfg.ProxyUser, cfg.ProxyPass)
	}

	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyURL(u),
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
	}

	endpoints := []string{
		"https://api.ipify.org?format=json",
		"https://ifconfig.me/ip",
		"http://ip-api.com/json/?fields=query",
	}

	var lastErr error
	for _, ep := range endpoints {
		started := time.Now()
		req, err := http.NewRequest(http.MethodGet, ep, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "3XUI-VPNGate-HealthCheck/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("出口探测 HTTP %d", resp.StatusCode)
			continue
		}
		exitIP := extractIPFromProbeBody(string(body))
		if exitIP == "" {
			lastErr = errors.New("出口探测响应未包含有效公网 IP")
			continue
		}
		latencyMS := int(time.Since(started).Milliseconds())
		if latencyMS < 1 {
			latencyMS = 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		exitInfo := m.ipIntel.LookupSingle(ctx, exitIP)
		cancel()
		return ProxyHealthResult{
			OK:        true,
			IP:        exitIP,
			LatencyMS: latencyMS,
			ExitInfo:  exitInfo,
		}
	}

	errMsg := "代理出口连通性检测失败"
	if lastErr != nil {
		errMsg = fmt.Sprintf("代理出口检测失败: %v", lastErr)
	}
	return ProxyHealthResult{
		OK:    false,
		IP:    "-",
		Error: errMsg,
	}
}

// GatewayStatus 返回全链路网关子服务与宿主环境自检报告
func (m *Manager) GatewayStatus() GatewayStatusReport {
	cfg := m.GetConfig()
	ps := m.ProxyServerInstance()

	// 1. 本地代理网关检测
	proxyRunning := ps != nil && ps.IsRunning()
	proxyDetails := fmt.Sprintf("监听地址: %s:%d", cfg.ProxyHost, cfg.ProxyPort)
	proxyErr := ""
	if proxyRunning {
		connectHost := cfg.ProxyHost
		if connectHost == "0.0.0.0" || connectHost == "" {
			connectHost = "127.0.0.1"
		} else if connectHost == "::" {
			connectHost = "::1"
		}
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(connectHost, strconv.Itoa(ps.Port())), 800*time.Millisecond); err == nil {
			_ = c.Close()
		} else {
			proxyRunning = false
			proxyErr = fmt.Sprintf("本地代理端口拨号测试失败: %v", err)
		}
	} else {
		proxyErr = "本地代理网关未启动"
	}
	proxyItem := GatewayServiceItem{
		Name:    "本地代理网关 (HTTP/HTTPS/SOCKS5)",
		Status:  statusWord(proxyRunning),
		Details: proxyDetails,
		Error:   proxyErr,
	}

	// 2. OpenVPN 核心隧道检测
	m.mu.RLock()
	activeID := m.activeNodeID
	ovpnOK := m.isActiveTunnelRunningLocked()
	m.mu.RUnlock()
	ovpnDetails := "未连接节点"
	ovpnErr := ""
	if ovpnOK {
		ovpnDetails = "已连接节点: " + activeID
		if !m.isCustomProbe() && !TunInterfaceExists(DefaultTunInterface) {
			ovpnErr = "进程在线但未检测到虚拟网卡 tun0，请检查权限与路由表配置"
		}
	} else if activeID != "" {
		ovpnDetails = "节点 " + activeID + " 连接已断开"
		ovpnErr = "OpenVPN 核心进程已退出"
	}
	ovpnItem := GatewayServiceItem{
		Name:    "OpenVPN 核心隧道",
		Status:  statusWord(ovpnOK),
		Details: ovpnDetails,
		Error:   ovpnErr,
	}

	// 3. 后台守护协程心跳检测
	now := nowUnix()
	uptime := time.Since(m.serverStartedAt).Seconds()

	collectorTS := m.lastCollectorHeartbeat.Load()
	collectorOK := (collectorTS > 0 && now-collectorTS < 900) || uptime < 20
	collectorItem := GatewayServiceItem{
		Name:    "节点订阅同步协程",
		Status:  statusWord(collectorOK),
		Details: formatHeartbeat(collectorTS),
	}
	if !collectorOK {
		collectorItem.Error = "节点同步协程心跳超时"
	}

	checkerTS := m.lastCheckerHeartbeat.Load()
	checkerOK := (checkerTS > 0 && now-checkerTS < 120) || uptime < 40
	checkerItem := GatewayServiceItem{
		Name:    "出口健康监测协程",
		Status:  statusWord(checkerOK),
		Details: formatHeartbeat(checkerTS),
	}
	if !checkerOK {
		checkerItem.Error = "出口检测协程心跳超时"
	}

	pingerTS := m.lastPingerHeartbeat.Load()
	pingerOK := (pingerTS > 0 && now-pingerTS < 60) || uptime < 20
	pingerItem := GatewayServiceItem{
		Name:    "活跃节点测速协程",
		Status:  statusWord(pingerOK),
		Details: formatHeartbeat(pingerTS),
	}
	if !pingerOK {
		pingerItem.Error = "延迟测速协程心跳超时"
	}

	return GatewayStatusReport{
		OK:          proxyRunning,
		Services:    []GatewayServiceItem{proxyItem, ovpnItem, collectorItem, checkerItem, pingerItem},
		Environment: DiagnoseEnvironment(),
		CheckedAt:   now,
	}
}

// ValidateNodeAllowedByRouting 校验指定节点是否满足当前出站路由策略和 IP 类型限制
func ValidateNodeAllowedByRouting(node Node, cfg Config) error {
	if !MatchesRoutingIPType(node, cfg.RoutingIPType) {
		switch cfg.RoutingIPType {
		case "residential":
			return errors.New("当前策略仅允许疑似住宅 IP 节点，该节点不符合要求")
		case "hosting":
			return errors.New("当前策略仅允许机房 IP 节点，该节点不符合要求")
		}
	}
	switch cfg.RoutingMode {
	case "favorites":
		if !slices.Contains(cfg.FavoriteNodeIDs, node.ID) {
			return errors.New("当前处于「仅用收藏」模式，请先收藏该节点后再连接")
		}
	case "fixed_region":
		if !CountryMatches(node, cfg.ForceCountry) {
			return fmt.Errorf("当前已锁定地区「%s」，该节点位于 %s，不符合策略", cfg.ForceCountry, firstNonEmpty(node.CountryCN, node.CountryShort))
		}
	}
	return nil
}

// MatchesRoutingIPType 判断节点是否匹配配置的 IP 类型过滤模式
func MatchesRoutingIPType(node Node, mode string) bool {
	switch mode {
	case "", "all":
		return true
	case "residential":
		return node.IPType == "residential" || node.IPType == "mobile"
	case "hosting":
		return node.IPType == "hosting"
	default:
		return true
	}
}

// CountryMatches 匹配节点的国家代码、英文全称或中文名
func CountryMatches(node Node, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return true
	}
	if strings.EqualFold(node.CountryShort, t) || strings.EqualFold(node.CountryLong, t) || strings.EqualFold(node.CountryCN, t) {
		return true
	}
	if strings.EqualFold(TranslateCountry(node.CountryLong), t) {
		return true
	}
	return false
}

// IsActiveTunnelRunning 返回活跃 OpenVPN 隧道是否在运行
func (m *Manager) IsActiveTunnelRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.isActiveTunnelRunningLocked()
}

func (m *Manager) isActiveTunnelRunningLocked() bool {
	if m.activeNodeID == "" {
		return false
	}
	if m.isCustomProbeLocked() {
		return true
	}
	return m.activeCmd != nil && m.activeCmd.Process != nil && m.activeCmd.ProcessState == nil
}

func (m *Manager) isCustomProbe() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.isCustomProbeLocked()
}

func (m *Manager) isCustomProbeLocked() bool {
	return m.customProbe
}

func (m *Manager) enforceActiveNodeAllowedByRouting(reason string) string {
	m.mu.RLock()
	activeID := m.activeNodeID
	cfg := m.cfg
	var activeNode *Node
	for i := range m.nodes {
		if m.nodes[i].ID == activeID {
			cp := m.nodes[i]
			activeNode = &cp
			break
		}
	}
	m.mu.RUnlock()

	if activeNode == nil {
		return ""
	}
	if err := ValidateNodeAllowedByRouting(*activeNode, cfg); err == nil {
		if cfg.RoutingMode == "fixed_ip" && cfg.FixedNodeID != "" && cfg.FixedNodeID != activeID {
			go func(id string) {
				_, _ = m.ConnectNode(id, true)
			}(cfg.FixedNodeID)
			return fmt.Sprintf("%s，正在切换至锁定节点 %s", reason, cfg.FixedNodeID)
		}
		return ""
	}

	if replacement := m.selectBestCandidate(activeID); replacement != nil {
		go func(id string) {
			_, _ = m.ConnectNode(id, true)
		}(replacement.ID)
		return fmt.Sprintf("%s，当前节点不符合新策略，正在自动切换至 %s (%s)", reason, replacement.HostName, replacement.CountryCN)
	}

	m.stopActiveOpenVPN()
	m.mu.Lock()
	m.state.ActiveOpenVPNNodeID = ""
	m.state.TunnelReady = false
	m.state.ProxyReady = false
	m.state.ProxyOK = false
	m.state.ProxyIP = "-"
	m.state.ActiveNodeLatency = "未连接"
	m.state.LastCheckMessage = reason + "，当前无符合条件的可用节点"
	m.state.Revision++
	m.mu.Unlock()
	return reason + "，已断开不合规连接（暂无符合条件的可用节点）"
}

func (m *Manager) selectBestCandidate(excludeID string) *Node {
	cfg := m.GetConfig()
	nodes := m.GetNodes(false)
	for _, n := range nodes {
		if n.ID == excludeID || n.ProbeStatus != "available" {
			continue
		}
		if err := ValidateNodeAllowedByRouting(n, cfg); err != nil {
			continue
		}
		if cfg.RoutingMode == "fixed_ip" && cfg.FixedNodeID != "" && n.ID != cfg.FixedNodeID {
			continue
		}
		cp := n
		return &cp
	}
	return nil
}

func (m *Manager) recoverPreviousNode(prevID string) {
	if prevID == "" || !m.GetConfig().ConnectionEnabled {
		return
	}
	if _, err := m.ConnectNode(prevID, true); err != nil {
		m.log("WARNING", "Connect", fmt.Sprintf("回滚连接原节点 %s 失败: %v", prevID, err))
	}
}

func (m *Manager) applyProxyHealthResult(res ProxyHealthResult) {
	m.mu.Lock()
	defer m.mu.Unlock()
	activeRunning := m.isActiveTunnelRunningLocked()
	if res.OK {
		m.consecutiveFailures = 0
		m.state.ProxyOK = true
		m.state.TunnelReady = activeRunning
		m.state.ProxyReady = activeRunning
		m.state.ProxyIP = res.IP
		m.state.ProxyExitInfo = res.ExitInfo
		m.state.ProxyLatencyMS = res.LatencyMS
		m.state.ProxyError = ""
	} else {
		m.state.ProxyOK = false
		m.state.ProxyReady = false
		m.state.ProxyIP = "-"
		m.state.ProxyLatencyMS = 0
		m.state.ProxyError = res.Error
	}
	m.state.Revision++
}

// 后台守护协程：定时拉取订阅与探测节点
func (m *Manager) collectorLoop() {
	m.lastCollectorHeartbeat.Store(nowUnix())
	// 启动后延迟 2 秒触发首次同步
	select {
	case <-time.After(2 * time.Second):
	case <-m.stopCh:
		return
	}
	if m.GetConfig().Enabled {
		m.MaintainValidNodes(false)
	}
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		m.lastCollectorHeartbeat.Store(nowUnix())
		select {
		case <-ticker.C:
			m.lastCollectorHeartbeat.Store(nowUnix())
			if m.GetConfig().Enabled {
				m.MaintainValidNodes(false)
			}
		case <-m.stopCh:
			return
		}
	}
}

// 后台守护协程：批量补全节点入口 IP 归属与类型
func (m *Manager) ipEnrichmentLoop() {
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.ipEnrichWakeCh:
		case <-ticker.C:
		case <-m.stopCh:
			return
		}
		nodes := m.GetNodes(true)
		if len(nodes) == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		updated := m.ipIntel.EnrichNodes(ctx, nodes)
		cancel()
		if updated > 0 {
			byID := make(map[string]Node, len(nodes))
			for _, n := range nodes {
				byID[n.ID] = n
			}
			m.mu.Lock()
			for i := range m.nodes {
				if en, ok := byID[m.nodes[i].ID]; ok {
					m.nodes[i].Owner = en.Owner
					m.nodes[i].ASN = en.ASN
					m.nodes[i].ASName = en.ASName
					m.nodes[i].Location = en.Location
					m.nodes[i].GeoCountryShort = en.GeoCountryShort
					m.nodes[i].IPType = en.IPType
					m.nodes[i].Quality = en.Quality
					m.nodes[i].IsProxy = en.IsProxy
					m.nodes[i].IsHosting = en.IsHosting
					m.nodes[i].IsMobile = en.IsMobile
					m.nodes[i].IPTypeReason = en.IPTypeReason
					m.nodes[i].IPTypeConfidence = en.IPTypeConfidence
					m.nodes[i].IPTypeSources = en.IPTypeSources
				}
			}
			m.state.Revision++
			m.saveNodesLocked()
			m.mu.Unlock()
		}
	}
}

// attemptAutoRecoverIfDisconnected 在隧道进程意外退出时执行快速自动恢复或切换至下一个符合策略的可用节点
func (m *Manager) attemptAutoRecoverIfDisconnected() bool {
	cfg := m.GetConfig()
	if !cfg.Enabled || !cfg.AutoConnect || !cfg.ConnectionEnabled {
		return false
	}
	m.mu.RLock()
	isConnecting := m.state.IsConnecting
	prevID := m.activeNodeID
	running := m.isActiveTunnelRunningLocked()
	m.mu.RUnlock()

	if running || isConnecting {
		return false
	}

	// 若原隧道进程已崩溃退出，先清理残留路由与状态，并将刚崩溃节点标记为待复测避免立即反复撞同一故障节点
	if prevID != "" {
		m.stopActiveOpenVPN()
		m.mu.Lock()
		m.state.ActiveOpenVPNNodeID = ""
		m.state.TunnelReady = false
		m.state.ProxyReady = false
		m.state.ProxyOK = false
		m.state.ProxyIP = "-"
		m.state.ActiveNodeLatency = "已断开，正在切换"
		m.state.Revision++
		m.mu.Unlock()
		m.log("WARNING", "HealthCheck", fmt.Sprintf("检测到节点 %s 的 OpenVPN 进程已意外断开，正在自动切换至可用节点", prevID))
	}

	var next *Node
	if cfg.RoutingMode == "fixed_ip" && strings.TrimSpace(cfg.FixedNodeID) != "" {
		for _, n := range m.GetNodes(false) {
			if n.ID == cfg.FixedNodeID {
				cp := n
				next = &cp
				break
			}
		}
	} else {
		next = m.selectBestCandidate(prevID)
		if next == nil && prevID != "" {
			next = m.selectBestCandidate("")
		}
	}
	if next == nil {
		return false
	}
	if _, err := m.ConnectNode(next.ID, true); err != nil {
		m.log("WARNING", "HealthCheck", fmt.Sprintf("断线自动重连节点 %s 失败: %v", next.ID, err))
		return false
	}
	return true
}

// 后台守护协程：定期检测隧道进程存活与代理出口连通性，进程断开 30 秒内自动重连/切线，假死连续失败 3 次自动切换节点
func (m *Manager) proxyCheckerLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		m.lastCheckerHeartbeat.Store(nowUnix())
		select {
		case <-ticker.C:
			m.lastCheckerHeartbeat.Store(nowUnix())
			cfg := m.GetConfig()
			if !cfg.Enabled || !cfg.ConnectionEnabled {
				continue
			}
			// 1. 隧道进程若已意外退出，30 秒内立即自动切线或重连
			if !m.IsActiveTunnelRunning() {
				m.attemptAutoRecoverIfDisconnected()
				continue
			}
			// 2. 进程存活但出口假死时，连续失败 3 次自动切换至下一个可用节点
			res := m.CheckProxyHealth()
			m.applyProxyHealthResult(res)
			if !res.OK && cfg.RoutingMode != "fixed_ip" {
				m.mu.Lock()
				curID := m.activeNodeID
				if m.lastFailNodeID != curID {
					m.lastFailNodeID = curID
					m.consecutiveFailures = 1
				} else {
					m.consecutiveFailures++
				}
				fails := m.consecutiveFailures
				m.mu.Unlock()
				if fails >= 3 {
					m.log("WARNING", "HealthCheck", fmt.Sprintf("活跃节点 %s 连续 %d 次出口自检失败，准备自动切换节点", curID, fails))
					// 将连续失活节点置为 failed，避免随后立刻又切回同一假死节点
					m.mu.Lock()
					for i := range m.nodes {
						if m.nodes[i].ID == curID {
							m.nodes[i].ProbeStatus = "failed"
							m.nodes[i].ProbeError = "出口连续健康检测失败"
							break
						}
					}
					m.state.ValidNodes = countAvailableNodes(m.nodes)
					m.state.Revision++
					m.mu.Unlock()
					if next := m.selectBestCandidate(curID); next != nil {
						_, _ = m.ConnectNode(next.ID, true)
					}
				}
			}
		case <-m.stopCh:
			return
		}
	}
}

// 后台守护协程：定时测速当前活跃节点延迟
func (m *Manager) activePingerLoop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		m.lastPingerHeartbeat.Store(nowUnix())
		select {
		case <-ticker.C:
			m.lastPingerHeartbeat.Store(nowUnix())
			m.mu.RLock()
			activeID := m.activeNodeID
			var host string
			var port int
			for _, n := range m.nodes {
				if n.ID == activeID {
					host = n.RemoteHost
					port = n.RemotePort
					break
				}
			}
			m.mu.RUnlock()
			if activeID == "" || host == "" || port <= 0 {
				continue
			}
			ms := MeasureTCPLatencyMS(host, port, DetectPhysicalInterface())
			if ms > 0 {
				m.mu.Lock()
				if m.activeNodeID == activeID {
					m.state.ActiveNodeLatencyMS = ms
					m.state.ActiveNodeLatency = fmt.Sprintf("%d ms", ms)
					for i := range m.nodes {
						if m.nodes[i].ID == activeID {
							m.nodes[i].LatencyMS = ms
							break
						}
					}
					m.state.Revision++
				}
				m.mu.Unlock()
			}
		case <-m.stopCh:
			return
		}
	}
}

func (m *Manager) startOrRestartProxyWithFallback(cfg Config) error {
	err := m.startOrRestartProxy(cfg)
	if err == nil || cfg.ProxyPort == 0 {
		return err
	}
	// 首选端口被占用时，向上顺延尝试最多 50 个相邻端口避免本地代理网关无法启动
	origPort := cfg.ProxyPort
	for offset := 1; offset <= 50; offset++ {
		candidate := origPort + offset
		if candidate > 65535 {
			break
		}
		tryCfg := cfg
		tryCfg.ProxyPort = candidate
		if tryErr := m.startOrRestartProxy(tryCfg); tryErr == nil {
			m.mu.Lock()
			m.cfg.ProxyPort = candidate
			m.saveConfigLocked()
			m.mu.Unlock()
			m.log("WARNING", "Proxy", fmt.Sprintf("首选代理端口 %d 被占用，已自动切换至空闲端口 %d", origPort, candidate))
			return nil
		}
	}
	return err
}

func (m *Manager) startOrRestartProxy(cfg Config) error {
	m.mu.Lock()
	old := m.proxySrv
	m.proxySrv = nil
	m.mu.Unlock()
	if old != nil {
		old.Stop()
	}

	ps := NewProxyServer(
		cfg.ProxyHost,
		cfg.ProxyPort,
		cfg.ProxyUser,
		cfg.ProxyPass,
		DefaultTunInterface,
		cfg.TunDNS,
		DefaultMaxProxyConnections,
		m.log,
	)
	if err := ps.Start(); err != nil {
		return err
	}

	m.mu.Lock()
	m.proxySrv = ps
	m.state.ProxyRunning = true
	m.state.LocalProxyPort = ps.Port()
	m.state.LocalProxy = m.formatLocalProxyURL(cfg.ProxyHost, ps.Port())
	m.state.Revision++
	m.mu.Unlock()
	return nil
}

func (m *Manager) cancelPendingConnect() {
	m.mu.Lock()
	cancel := m.connectCancel
	m.connectCancel = nil
	m.connectAttemptSeq++
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *Manager) stopActiveOpenVPN() {
	m.mu.Lock()
	cmd := m.activeCmd
	m.activeCmd = nil
	m.activeNodeID = ""
	table := m.cfg.RouteTable
	prio := m.cfg.RoutePriority
	m.mu.Unlock()

	CleanupPolicyRouting(DefaultTunInterface, table, prio)
	ClearTunDNSCache()
	if cmd != nil {
		m.ovpnRunner.StopProcess(cmd)
	}
}

func (m *Manager) acquireTestSlot() int {
	m.slotMu.Lock()
	defer m.slotMu.Unlock()
	for i := 1; i <= 64; i++ {
		if !m.usedSlots[i] {
			m.usedSlots[i] = true
			return i
		}
	}
	return 65
}

func (m *Manager) releaseTestSlot(slot int) {
	m.slotMu.Lock()
	defer m.slotMu.Unlock()
	delete(m.usedSlots, slot)
}

func (m *Manager) triggerIPEnrichment() {
	select {
	case m.ipEnrichWakeCh <- struct{}{}:
	default:
	}
}

func (m *Manager) setScanState(phase, msg string) {
	m.mu.Lock()
	m.state.ScanPhase = phase
	m.state.ScanMessage = msg
	m.state.LastCheckMessage = msg
	m.state.Revision++
	m.mu.Unlock()
}

func (m *Manager) fetchText(ctx context.Context, targetURL string, upstreamProxy string) (string, error) {
	transport := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	if strings.TrimSpace(upstreamProxy) != "" {
		ptype, host, port, user, pass, ok := parseUpstreamProxy(upstreamProxy)
		if ok {
			if ptype == "socks" {
				var auth *proxy.Auth
				if user != "" {
					auth = &proxy.Auth{User: user, Password: pass}
				}
				dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort(host, strconv.Itoa(port)), auth, proxy.Direct)
				if err == nil {
					if cd, ok := dialer.(proxy.ContextDialer); ok {
						transport.DialContext = cd.DialContext
					} else {
						transport.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
							return dialer.Dial(network, addr)
						}
					}
				}
			} else {
				u := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, strconv.Itoa(port))}
				if user != "" {
					u.User = url.UserPassword(user, pass)
				}
				transport.Proxy = http.ProxyURL(u)
			}
		}
	}

	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "3XUI-VPNGate/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxSnapshotBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > MaxSnapshotBytes {
		return "", errors.New("订阅响应体积超出上限")
	}
	return string(raw), nil
}

func (m *Manager) log(level, module, message string) {
	entry := LogEntry{
		Time:    time.Now().Format("2006-01-02 15:04:05"),
		Level:   level,
		Module:  module,
		Message: message,
	}
	m.mu.Lock()
	if len(m.logs) >= MaxLogEntries {
		m.logs = m.logs[len(m.logs)-MaxLogEntries+1:]
	}
	m.logs = append(m.logs, entry)
	snapshot := append([]LogEntry(nil), m.logs...)
	m.mu.Unlock()

	logFile := filepath.Join(m.dataDir, "logs", time.Now().Format("2006-01-02")+".json")
	if raw, err := json.MarshalIndent(snapshot, "", "  "); err == nil {
		_ = writeFileAtomic(logFile, raw, 0o600)
	}
}

func (m *Manager) loadPersistedData() {
	if raw, err := os.ReadFile(filepath.Join(m.dataDir, "config.json")); err == nil {
		var loaded Config
		if json.Unmarshal(raw, &loaded) == nil {
			if loaded.ProxyHost == "" {
				loaded.ProxyHost = DefaultProxyHost
			}
			if loaded.ProxyPort < 1024 || loaded.ProxyPort > 65535 {
				loaded.ProxyPort = DefaultProxyPort
			}
			if loaded.RoutingMode == "" {
				loaded.RoutingMode = "auto"
			}
			if loaded.RoutingIPType == "" {
				loaded.RoutingIPType = "all"
			}
			if loaded.TunDNS == "" {
				loaded.TunDNS = DefaultTunDNS
			}
			if loaded.RouteTable <= 0 {
				loaded.RouteTable = DefaultRouteTable
			}
			if loaded.RoutePriority <= 0 {
				loaded.RoutePriority = DefaultRoutePriority
			}
			if loaded.ProbeWorkers <= 0 {
				loaded.ProbeWorkers = DefaultProbeWorkers
			}
			if loaded.APISourceDeadlineSec <= 0 {
				loaded.APISourceDeadlineSec = DefaultAPISourceDeadlineSec
			}
			if loaded.XrayOutboundTag == "" {
				loaded.XrayOutboundTag = DefaultXrayOutboundTag
			}
			m.cfg = loaded
		}
	}
	if raw, err := os.ReadFile(filepath.Join(m.dataDir, "nodes.json")); err == nil {
		var loaded []Node
		if json.Unmarshal(raw, &loaded) == nil {
			m.nodes = loaded
		}
	}
	if raw, err := os.ReadFile(filepath.Join(m.dataDir, "blacklist.json")); err == nil {
		var loaded map[string]BlacklistEntry
		if json.Unmarshal(raw, &loaded) == nil && loaded != nil {
			m.blacklist = loaded
		}
	}
	logFile := filepath.Join(m.dataDir, "logs", time.Now().Format("2006-01-02")+".json")
	if raw, err := os.ReadFile(logFile); err == nil {
		var loaded []LogEntry
		if json.Unmarshal(raw, &loaded) == nil {
			if len(loaded) > MaxLogEntries {
				loaded = loaded[len(loaded)-MaxLogEntries:]
			}
			m.logs = loaded
		}
	}
}

func (m *Manager) saveConfigLocked() {
	if raw, err := json.MarshalIndent(m.cfg, "", "  "); err == nil {
		_ = writeFileAtomic(filepath.Join(m.dataDir, "config.json"), raw, 0o600)
	}
}

func (m *Manager) saveNodesLocked() {
	if raw, err := json.MarshalIndent(m.nodes, "", "  "); err == nil {
		_ = writeFileAtomic(filepath.Join(m.dataDir, "nodes.json"), raw, 0o600)
	}
}

func (m *Manager) saveBlacklistLocked() {
	if raw, err := json.MarshalIndent(m.blacklist, "", "  "); err == nil {
		_ = writeFileAtomic(filepath.Join(m.dataDir, "blacklist.json"), raw, 0o600)
	}
}

func (m *Manager) purgeExpiredBlacklist() {
	now := nowUnix()
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for id, entry := range m.blacklist {
		if entry.ExpiresAt <= now {
			delete(m.blacklist, id)
			changed = true
		}
	}
	if changed {
		m.saveBlacklistLocked()
	}
}

func (m *Manager) formatLocalProxyURL(host string, port int) string {
	if host == "" {
		host = DefaultProxyHost
	}
	if strings.Contains(host, ":") {
		return fmt.Sprintf("http://[%s]:%d", host, port)
	}
	return fmt.Sprintf("http://%s:%d", host, port)
}

func sortAllNodes(nodes []Node) {
	rank := func(status string) int {
		switch status {
		case "available":
			return 0
		case "testing":
			return 1
		case "pending":
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if a.Active != b.Active {
			return a.Active
		}
		ra, rb := rank(a.ProbeStatus), rank(b.ProbeStatus)
		if ra != rb {
			return ra < rb
		}
		if a.CountryShort != b.CountryShort {
			return a.CountryShort < b.CountryShort
		}
		la, lb := a.LatencyMS, b.LatencyMS
		if la <= 0 {
			la = 999999
		}
		if lb <= 0 {
			lb = 999999
		}
		if la != lb {
			return la < lb
		}
		return a.Score > b.Score
	})
}

func countAvailableNodes(nodes []Node) int {
	c := 0
	for _, n := range nodes {
		if n.ProbeStatus == "available" {
			c++
		}
	}
	return c
}

func normalizeCountryCodes(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		code := strings.ToUpper(strings.TrimSpace(item))
		if len(code) != 2 {
			continue
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

func extractIPFromProbeBody(body string) string {
	trimmed := strings.TrimSpace(body)
	if ip := PublicIP(trimmed); ip != "" {
		return ip
	}
	var obj map[string]any
	if json.Unmarshal([]byte(trimmed), &obj) == nil {
		for _, k := range []string{"ip", "query", "origin"} {
			if ip := PublicIP(asString(obj[k])); ip != "" {
				return ip
			}
		}
	}
	return ""
}

func statusWord(ok bool) string {
	if ok {
		return "running"
	}
	return "stopped"
}

func formatHeartbeat(ts int64) string {
	if ts <= 0 {
		return "等待首次心跳"
	}
	return "上次心跳: " + time.Unix(ts, 0).Format("2006-01-02 15:04:05")
}
