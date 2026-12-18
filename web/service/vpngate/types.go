// Package vpngate 提供原生 Go 实现的 VPNGate 节点管理、OpenVPN 隧道策略路由、
// 本地 HTTP/HTTPS/SOCKS5 代理网关及 IP 归属分析功能，完整融合 AimiliVPN 核心能力。
package vpngate

import (
	"time"
)

const (
	// DefaultProxyHost 本地代理默认监听回环地址
	DefaultProxyHost = "127.0.0.1"
	// DefaultProxyPort 本地代理默认端口（与 AimiliVPN 保持一致）
	DefaultProxyPort = 7928
	// DefaultTunInterface 活跃 OpenVPN 隧道使用的虚拟网卡名称
	DefaultTunInterface = "tun0"
	// DefaultTunDNS 经由 tun0 隧道解析域名时默认使用的公共 DNS 列表
	DefaultTunDNS = "8.8.8.8,1.1.1.1"
	// DefaultRouteTable 策略路由使用的独立路由表编号
	DefaultRouteTable = 100
	// DefaultRoutePriority 策略路由规则优先级
	DefaultRoutePriority = 1000
	// DefaultProbeWorkers 默认并发探测协程数
	DefaultProbeWorkers = 5
	// DefaultAPISourceDeadlineSec 默认单个订阅源拉取超时时间（秒）
	DefaultAPISourceDeadlineSec = 10
	// DefaultMaxProxyConnections 本地代理默认最大并发连接数
	DefaultMaxProxyConnections = 256
	// DefaultManualTestLimit 单次手动批量测速最大节点数
	DefaultManualTestLimit = 50
	// DefaultXrayOutboundTag 默认同步至 Xray 配置的出站标签名
	DefaultXrayOutboundTag = "vpngate-proxy"
	// DefaultAPIURL 官方 VPNGate 节点列表接口地址
	DefaultAPIURL = "https://www.vpngate.net/api/iphone/"
	// DefaultMirrorCSVURL GitHub Pages 备用订阅快照地址
	DefaultMirrorCSVURL = "https://openmili.github.io/aimili-vpngate/vpngate.csv"
	// DefaultMirrorMetaURL GitHub Pages 备用订阅元数据地址
	DefaultMirrorMetaURL = "https://openmili.github.io/aimili-vpngate/vpngate.meta.json"
	// IPClassificationVersion IP 类型分类缓存版本号
	IPClassificationVersion = 5
	// IPCacheTTLSeconds IP 归属信息本地缓存有效期（7 天）
	IPCacheTTLSeconds = 7 * 24 * 3600
	// BlacklistTTLSeconds 探测失败节点黑名单冷却时间（24 小时）
	BlacklistTTLSeconds = 24 * 3600
	// MaxLogEntries 单次接口返回及内存保留的最大日志条数
	MaxLogEntries = 500
)

// Config 描述 VPNGate 网关的持久化配置
type Config struct {
	Enabled              bool     `json:"enabled"`                 // 是否启用 VPNGate 后台自动维护与连接
	AutoConnect          bool     `json:"auto_connect"`            // 启动或检测到可用节点后是否自动连接
	ConnectionEnabled    bool     `json:"connection_enabled"`      // 当前是否处于允许连接状态（手动断开时置为 false）
	ProxyHost            string   `json:"proxy_host"`              // 本地代理监听地址，默认 127.0.0.1
	ProxyPort            int      `json:"proxy_port"`              // 本地代理监听端口，默认 7928
	ProxyUser            string   `json:"proxy_user"`              // 本地代理可选认证用户名
	ProxyPass            string   `json:"proxy_pass"`              // 本地代理可选认证密码
	RoutingMode          string   `json:"routing_mode"`            // 出站路由策略：auto / fixed_region / fixed_ip / favorites
	ForceCountry         string   `json:"force_country"`           // 固定地区模式锁定的国家代码或名称
	RoutingIPType        string   `json:"routing_ip_type"`         // IP 类型过滤：all / residential / hosting
	FixedNodeID          string   `json:"fixed_node_id"`           // 固定 IP 模式锁定的节点 ID
	FavoriteNodeIDs      []string `json:"favorite_node_ids"`       // 收藏的节点 ID 列表
	DiscoveryCountries   []string `json:"discovery_countries"`     // 后台订阅发现的国家代码范围（空表示全部）
	UpstreamProxy        string   `json:"upstream_proxy"`          // 可选上游代理 URL（http:// 或 socks5://），用于订阅拉取和 TCP OpenVPN
	TunDNS               string   `json:"tun_dns"`                 // 通过 tun0 解析域名时使用的 DNS 服务器（逗号分隔）
	RouteTable           int      `json:"route_table"`             // Linux 策略路由表编号
	RoutePriority        int      `json:"route_priority"`          // Linux 策略路由优先级
	ProbeWorkers         int      `json:"probe_workers"`           // 并发节点探测数量
	APISourceDeadlineSec int      `json:"api_source_deadline_sec"` // 订阅源拉取超时时间（秒）
	XrayOutboundTag      string   `json:"xray_outbound_tag"`       // 同步至 Xray 的出站标签
}

// DefaultConfig 返回默认配置
func DefaultConfig() Config {
	return Config{
		Enabled:              true,
		AutoConnect:          true,
		ConnectionEnabled:    true,
		ProxyHost:            DefaultProxyHost,
		ProxyPort:            DefaultProxyPort,
		RoutingMode:          "auto",
		RoutingIPType:        "all",
		FavoriteNodeIDs:      []string{},
		DiscoveryCountries:   []string{},
		TunDNS:               DefaultTunDNS,
		RouteTable:           DefaultRouteTable,
		RoutePriority:        DefaultRoutePriority,
		ProbeWorkers:         DefaultProbeWorkers,
		APISourceDeadlineSec: DefaultAPISourceDeadlineSec,
		XrayOutboundTag:      DefaultXrayOutboundTag,
	}
}

// Node 描述单个 VPNGate 节点及其探测、归属信息
type Node struct {
	ID               string   `json:"id"`
	HostName         string   `json:"hostname"`
	IP               string   `json:"ip"`
	RemoteHost       string   `json:"remote_host"`
	RemotePort       int      `json:"remote_port"`
	Proto            string   `json:"proto"`
	Score            int64    `json:"score"`
	Ping             int      `json:"ping"`
	Speed            int64    `json:"speed"`
	CountryLong      string   `json:"country_long"`
	CountryShort     string   `json:"country_short"`
	CountryCN        string   `json:"country_cn"`
	Sessions         int      `json:"sessions"`
	ProbeStatus      string   `json:"probe_status"` // available / testing / pending / failed
	ProbeError       string   `json:"probe_error"`
	LatencyMS        int      `json:"latency_ms"`
	LastTestedAt     int64    `json:"last_tested_at"`
	Active           bool     `json:"active"`
	Favorite         bool     `json:"favorite"`
	Owner            string   `json:"owner"`
	ASN              string   `json:"asn"`
	ASName           string   `json:"as_name"`
	Location         string   `json:"location"`
	GeoCountryShort  string   `json:"geo_country_short"`
	IPType           string   `json:"ip_type"` // residential / hosting / mobile / unknown
	Quality          string   `json:"quality"` // normal / mobile / datacenter / proxy
	IsProxy          bool     `json:"is_proxy"`
	IsHosting        bool     `json:"is_hosting"`
	IsMobile         bool     `json:"is_mobile"`
	IPTypeReason     string   `json:"ip_type_reason"`
	IPTypeConfidence string   `json:"ip_type_confidence"`
	IPTypeSources    []string `json:"ip_type_sources"`
	ConfigFile       string   `json:"config_file"`
	ConfigText       string   `json:"config_text,omitempty"`
}

// State 描述 VPNGate 网关的实时运行状态
type State struct {
	Enabled                bool          `json:"enabled"`
	APIURL                 string        `json:"api_url"`
	MirrorURL              string        `json:"mirror_url"`
	ScanPhase              string        `json:"scan_phase"` // idle / fetching / probing / ready / error
	ScanMessage            string        `json:"scan_message"`
	LastFetchStatus        string        `json:"last_fetch_status"`
	LastFetchSource        string        `json:"last_fetch_source"`
	LastFetchAt            int64         `json:"last_fetch_at"`
	LastCheckMessage       string        `json:"last_check_message"`
	MirrorFreshnessWarning string        `json:"mirror_freshness_warning"`
	LocalProxy             string        `json:"local_proxy"`
	LocalProxyHost         string        `json:"local_proxy_host"`
	LocalProxyPort         int           `json:"local_proxy_port"`
	ProxyAuthEnabled       bool          `json:"proxy_auth_enabled"`
	ProxyRunning           bool          `json:"proxy_running"`
	ActiveOpenVPNNodeID    string        `json:"active_openvpn_node_id"`
	PendingNodeID          string        `json:"pending_node_id"`
	IsConnecting           bool          `json:"is_connecting"`
	TunnelReady            bool          `json:"tunnel_ready"`
	ProxyReady             bool          `json:"proxy_ready"`
	ProxyOK                bool          `json:"proxy_ok"`
	ProxyIP                string        `json:"proxy_ip"`
	ProxyExitInfo          *IPCacheEntry `json:"proxy_exit_info,omitempty"`
	ProxyLatencyMS         int           `json:"proxy_latency_ms"`
	ProxyError             string        `json:"proxy_error"`
	ActiveNodeLatency      string        `json:"active_node_latency"`
	ActiveNodeLatencyMS    int           `json:"active_node_latency_ms"`
	ValidNodes             int           `json:"valid_nodes"`
	TotalNodes             int           `json:"total_nodes"`
	BlacklistedNodes       int           `json:"blacklisted_nodes"`
	Revision               int64         `json:"revision"`
	PlatformSupported      bool          `json:"platform_supported"`
	PlatformNotice         string        `json:"platform_notice"`
}

// IPCacheEntry 描述单个公网 IP 的归属与类型分类缓存条目
type IPCacheEntry struct {
	Owner                 string   `json:"owner"`
	ASN                   string   `json:"asn"`
	ASName                string   `json:"as_name"`
	Location              string   `json:"location"`
	GeoCountryShort       string   `json:"geo_country_short"`
	IPType                string   `json:"ip_type"`
	Quality               string   `json:"quality"`
	IsProxy               bool     `json:"is_proxy"`
	IsHosting             bool     `json:"is_hosting"`
	IsMobile              bool     `json:"is_mobile"`
	IPTypeReason          string   `json:"ip_type_reason"`
	IPTypeConfidence      string   `json:"ip_type_confidence"`
	IPTypeSources         []string `json:"ip_type_sources"`
	ClassificationVersion int      `json:"classification_version"`
	CachedAt              float64  `json:"cached_at"`
	RetryLookup           bool     `json:"retry_lookup,omitempty"`
}

// BlacklistEntry 描述节点黑名单记录
type BlacklistEntry struct {
	NodeID    string `json:"node_id"`
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	ExpiresAt int64  `json:"expires_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// LogEntry 描述结构化网关运行日志
type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Module  string `json:"module"`
	Message string `json:"message"`
}

// GatewayServiceItem 描述网关自检的单个子服务健康状态
type GatewayServiceItem struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // running / stopped / warning
	Details string `json:"details"`
	Error   string `json:"error"`
}

// GatewayStatusReport 描述网关完整自检报告
type GatewayStatusReport struct {
	OK          bool                 `json:"ok"`
	Services    []GatewayServiceItem `json:"services"`
	Environment []GatewayServiceItem `json:"environment"`
	CheckedAt   int64                `json:"checked_at"`
}

// ProxyHealthResult 描述出口健康检测结果
type ProxyHealthResult struct {
	OK        bool          `json:"ok"`
	IP        string        `json:"ip"`
	LatencyMS int           `json:"latency_ms"`
	Error     string        `json:"error,omitempty"`
	ExitInfo  *IPCacheEntry `json:"exit_info,omitempty"`
}

// NodesSnapshot 是返回给前端的聚合视图
type NodesSnapshot struct {
	Nodes    []Node `json:"nodes"`
	State    State  `json:"state"`
	Config   Config `json:"config"`
	Revision int64  `json:"revision"`
}

// nowUnix 返回当前 Unix 时间戳（秒）
func nowUnix() int64 {
	return time.Now().Unix()
}
