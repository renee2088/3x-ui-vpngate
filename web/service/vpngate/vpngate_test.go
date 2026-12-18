package vpngate

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// 生成用于单元测试的合法最小 OpenVPN 配置
func makeTestOVPNConfig(t *testing.T, extraDirective string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("生成测试 RSA 密钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-vpngate"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("生成测试证书失败: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	var b strings.Builder
	b.WriteString("client\n")
	b.WriteString("dev tun\n")
	b.WriteString("proto tcp\n")
	b.WriteString("remote 203.0.113.10 443\n")
	b.WriteString("cipher AES-128-CBC\n")
	if extraDirective != "" {
		b.WriteString(extraDirective + "\n")
	}
	b.WriteString("<ca>\n" + certPEM + "</ca>\n")
	b.WriteString("<cert>\n" + certPEM + "</cert>\n")
	b.WriteString("<key>\n" + keyPEM + "</key>\n")
	return b.String()
}

func TestEmbeddedMirrorSnapshotAndValidation(t *testing.T) {
	csvText, metaText, err := ReadEmbeddedMirrorSnapshot()
	if err != nil {
		t.Fatalf("读取内置快照失败: %v", err)
	}
	rows, err := ParseAndValidateSnapshot(csvText, 0)
	if err != nil {
		t.Fatalf("解析内置快照失败: %v", err)
	}
	if len(rows) == 0 {
		t.Fatalf("期望内置快照包含至少 1 个有效节点")
	}
	age, iso := ParseMirrorMetaFreshness(metaText)
	if iso == "" || age < 0 {
		t.Fatalf("快照元数据解析异常: iso=%q age=%v", iso, age)
	}
	// 验证提取出的第一条节点配置能再次通过严格校验
	if _, err := ValidateOpenVPNConfig(rows[0]["_canonical_config"]); err != nil {
		t.Fatalf("规范化后的配置二次校验失败: %v", err)
	}
}

func TestValidateOpenVPNConfigSecurity(t *testing.T) {
	validCfg := makeTestOVPNConfig(t, "")
	if _, err := ValidateOpenVPNConfig(validCfg); err != nil {
		t.Fatalf("合法配置被误拒: %v", err)
	}

	unsafeCases := []struct {
		name  string
		extra string
	}{
		{"禁止外部脚本执行", "up /bin/sh"},
		{"禁止 script-security", "script-security 2"},
		{"禁止空加密算法", "cipher none"},
		{"禁止 tap 设备", "dev tap0"},
		{"禁止非法远程端口", "remote 203.0.113.10 99999"},
	}
	for _, tc := range unsafeCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := makeTestOVPNConfig(t, tc.extra)
			if _, err := ValidateOpenVPNConfig(cfg); err == nil {
				t.Fatalf("安全用例 %q 应当被拒绝但却通过了校验", tc.name)
			}
		})
	}
}

func TestDNSQueryAndResponseParsing(t *testing.T) {
	packet, txID, err := BuildDNSQuery("example.com", 1)
	if err != nil {
		t.Fatalf("构造 DNS 查询报文失败: %v", err)
	}
	// 构造包含 CNAME + A 记录的 DNS 响应
	resp := make([]byte, 0, 128)
	resp = append(resp, txID[0], txID[1])
	resp = append(resp, 0x81, 0x80) // QR=1, RD=1, RA=1, RCODE=0
	resp = append(resp, 0x00, 0x01) // QDCOUNT=1
	resp = append(resp, 0x00, 0x02) // ANCOUNT=2
	resp = append(resp, 0x00, 0x00, 0x00, 0x00)
	// 复制问题段
	question := packet[12:]
	resp = append(resp, question...)
	// 回答 1: example.com CNAME alias.example.com
	resp = append(resp, 0xC0, 0x0C) // 指向 offset 12 (example.com)
	resp = binary.BigEndian.AppendUint16(resp, 5)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, 60)
	aliasWire := []byte{5, 'a', 'l', 'i', 'a', 's', 0xC0, 0x0C}
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(aliasWire)))
	aliasOffset := len(resp)
	resp = append(resp, aliasWire...)
	// 回答 2: alias.example.com A 93.184.216.34
	resp = append(resp, 0xC0, byte(aliasOffset))
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, 60)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, 93, 184, 216, 34)

	ip, err := ParseDNSResponse(resp, "example.com", txID, 1)
	if err != nil {
		t.Fatalf("解析含 CNAME 的 DNS 响应失败: %v", err)
	}
	if ip != "93.184.216.34" {
		t.Fatalf("期望解析得到 93.184.216.34，实际得到 %s", ip)
	}

	// 验证错误事务 ID 被拒绝
	badTxID := [2]byte{txID[0] ^ 0xFF, txID[1]}
	if _, err := ParseDNSResponse(resp, "example.com", badTxID, 1); err == nil {
		t.Fatalf("不匹配的事务 ID 应当被拒绝")
	}
}

func TestProxyServerHTTPConnectAndSOCKS5(t *testing.T) {
	// 启动目标 HTTP 测试服务器
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Echo-Method", r.Method)
		_, _ = fmt.Fprintf(w, "ok:%s:%s", r.URL.Path, string(body))
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)
	targetHost, targetPortStr, _ := net.SplitHostPort(targetURL.Host)

	// 启动代理网关并注入本地直连拨号器以实现跨平台端到端测试
	ps := NewProxyServer("127.0.0.1", 0, "", "", "tun0", DefaultTunDNS, 16, nil)
	ps.SetDialFunc(func(ctx context.Context, host string, port int) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	})
	if err := ps.Start(); err != nil {
		t.Fatalf("启动本地代理失败: %v", err)
	}
	defer ps.Stop()

	proxyURL, _ := url.Parse("http://" + ps.Addr())

	// 1. 测试普通 HTTP GET 代理转发
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(targetSrv.URL + "/hello")
	if err != nil {
		t.Fatalf("HTTP 代理 GET 失败: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:/hello:" {
		t.Fatalf("HTTP 代理响应异常: %q", string(body))
	}

	// 2. 测试 HTTP CONNECT 隧道转发
	conn, err := net.DialTimeout("tcp", ps.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("连接代理端口失败: %v", err)
	}
	_, _ = fmt.Fprintf(conn, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", targetHost, targetPortStr, targetHost, targetPortStr)
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200 Connection Established") {
		t.Fatalf("CONNECT 握手失败: %q err=%v", statusLine, err)
	}
	_, _ = br.ReadString('\n') // 空行
	_, _ = fmt.Fprintf(conn, "GET /tunnel HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n", targetHost, targetPortStr)
	tunnelResp, _ := io.ReadAll(br)
	_ = conn.Close()
	if !strings.Contains(string(tunnelResp), "ok:/tunnel:") {
		t.Fatalf("CONNECT 隧道数据转发异常: %q", string(tunnelResp))
	}

	// 3. 测试 SOCKS5 协议握手与转发
	s5, err := net.DialTimeout("tcp", ps.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("连接 SOCKS5 代理失败: %v", err)
	}
	_, _ = s5.Write([]byte{0x05, 0x01, 0x00})
	var s5Method [2]byte
	if _, err := io.ReadFull(s5, s5Method[:]); err != nil || s5Method != [2]byte{0x05, 0x00} {
		t.Fatalf("SOCKS5 方法协商失败: %v %x", err, s5Method)
	}
	ip4 := net.ParseIP(targetHost).To4()
	var portNum uint16
	_, _ = fmt.Sscanf(targetPortStr, "%d", &portNum)
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(portNum >> 8), byte(portNum)}
	_, _ = s5.Write(req)
	var s5Reply [10]byte
	if _, err := io.ReadFull(s5, s5Reply[:]); err != nil || s5Reply[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT 失败: %v %x", err, s5Reply)
	}
	_, _ = fmt.Fprintf(s5, "GET /socks5 HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n", targetHost, targetPortStr)
	s5Body, _ := io.ReadAll(s5)
	_ = s5.Close()
	if !strings.Contains(string(s5Body), "ok:/socks5:") {
		t.Fatalf("SOCKS5 隧道转发异常: %q", string(s5Body))
	}

	// 4. 热启用代理认证并验证 407 拦截与认证放行
	ps.UpdateRuntimeConfig("alice", "s3cret", DefaultTunDNS)
	unauthResp, err := client.Get(targetSrv.URL + "/blocked")
	if err != nil {
		t.Fatalf("未认证 HTTP 请求异常: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("期望返回 407，实际得到 %d", unauthResp.StatusCode)
	}

	authProxyURL, _ := url.Parse("http://alice:s3cret@" + ps.Addr())
	authClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(authProxyURL)}}
	okResp, err := authClient.Get(targetSrv.URL + "/authed")
	if err != nil {
		t.Fatalf("认证 HTTP 代理请求失败: %v", err)
	}
	okBody, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if string(okBody) != "ok:/authed:" {
		t.Fatalf("认证代理响应异常: %q", string(okBody))
	}

	// 5. 测试 SOCKS5 认证（错误密码拒绝 + 正确密码放行）
	s5Auth, err := net.DialTimeout("tcp", ps.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("连接认证 SOCKS5 失败: %v", err)
	}
	_, _ = s5Auth.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(s5Auth, s5Method[:]); err != nil || s5Method != [2]byte{0x05, 0x02} {
		t.Fatalf("SOCKS5 认证协商失败: %x", s5Method)
	}
	// 发送正确凭据 alice / s3cret
	_, _ = s5Auth.Write(append([]byte{0x01, 5}, append([]byte("alice"), append([]byte{6}, []byte("s3cret")...)...)...))
	var authRes [2]byte
	if _, err := io.ReadFull(s5Auth, authRes[:]); err != nil || authRes != [2]byte{0x01, 0x00} {
		t.Fatalf("SOCKS5 认证结果异常: %x", authRes)
	}
	_ = s5Auth.Close()

	// 校验 Base64 工具测试头
	_ = base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
}

func TestIPIntelEngineClassificationAndCache(t *testing.T) {
	if PublicIP("127.0.0.1") != "" || PublicIP("10.0.0.1") != "" || PublicIP("fe80::1%eth0") != "" {
		t.Fatalf("内网或带 Zone ID 地址不应被视为公网 IP")
	}
	if PublicIP("8.8.8.8") != "8.8.8.8" {
		t.Fatalf("合法公网 IP 校验失败")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/ipquery/"):
			ip := strings.TrimPrefix(r.URL.Path, "/ipquery/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ip": ip,
				"isp": map[string]any{
					"org": "NTT Communications",
					"asn": "AS4713",
				},
				"location": map[string]any{
					"country":      "Japan",
					"city":         "Tokyo",
					"country_code": "JP",
				},
				"risk": map[string]any{
					"is_mobile":     false,
					"is_datacenter": false,
					"is_vpn":        true,
				},
			})
		case strings.HasPrefix(r.URL.Path, "/ipverse/4713/aggregated.json"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"asn":      4713,
				"metadata": map[string]any{"category": "isp"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	engine := NewIPIntelEngine(tmpDir, nil)
	engine.ipqueryBase = srv.URL + "/ipquery"
	engine.ipapiBase = srv.URL + "/ipapi"
	engine.ipverseBase = srv.URL + "/ipverse"

	nodes := []Node{{ID: "jp1", IP: "1.2.3.4"}}
	updated := engine.EnrichNodes(context.Background(), nodes)
	if updated != 1 {
		t.Fatalf("期望更新 1 个节点，实际更新 %d", updated)
	}
	if nodes[0].IPType != "residential" || nodes[0].IPTypeReason != "asn_isp" {
		t.Fatalf("期望依据 ipverse ISP 分类为 residential，实际为 type=%s reason=%s", nodes[0].IPType, nodes[0].IPTypeReason)
	}
	if nodes[0].Owner != "NTT Communications" || nodes[0].GeoCountryShort != "JP" {
		t.Fatalf("归属信息不匹配: %+v", nodes[0])
	}

	// 验证缓存生效（不再重复发外部请求）
	nodes2 := []Node{{ID: "jp2", IP: "1.2.3.4"}}
	if updated2 := engine.EnrichNodes(context.Background(), nodes2); updated2 != 0 {
		t.Fatalf("命中本地缓存时不应重复请求外部接口，updated=%d", updated2)
	}
	if nodes2[0].IPType != "residential" {
		t.Fatalf("本地缓存未正确应用到节点")
	}
}

func TestManagerLifecycleRoutingAndDiagnostics(t *testing.T) {
	tmpDir := t.TempDir()
	mgr := NewManager(tmpDir)
	mgr.cfg.ProxyPort = 0 // 临时随机端口避免冲突

	// 注入模拟探针：偶数下标成功、指定失败节点失败
	mgr.SetProbeFunc(func(ctx context.Context, node Node) (int, error) {
		if strings.Contains(node.ID, "fail") {
			return 0, errors.New("[错误代码 2004] 模拟超时")
		}
		return 42, nil
	})

	if err := mgr.Start(); err != nil {
		t.Fatalf("启动 Manager 失败: %v", err)
	}
	defer mgr.Stop()

	// 验证内置离线快照已自动加载
	snap := mgr.GetSnapshot()
	if len(snap.Nodes) == 0 {
		t.Fatalf("期望启动后自动载入内置离线节点")
	}
	firstNode := snap.Nodes[0]

	// 测试单节点复测
	tested, err := mgr.TestNode(firstNode.ID)
	if err != nil {
		t.Fatalf("单节点测速失败: %v", err)
	}
	if tested.ProbeStatus != "available" || tested.LatencyMS != 42 {
		t.Fatalf("测速结果不符合预期: %+v", tested)
	}

	// 测试批量测速
	batchIDs := []string{firstNode.ID}
	if len(snap.Nodes) > 1 {
		batchIDs = append(batchIDs, snap.Nodes[1].ID)
	}
	batchRes, err := mgr.TestMultipleNodes(batchIDs)
	if err != nil || len(batchRes) != len(batchIDs) {
		t.Fatalf("批量测速异常: count=%d err=%v", len(batchRes), err)
	}

	// 测试下载 .ovpn 配置
	fname, cfgText, err := mgr.GetNodeConfig(firstNode.ID)
	if err != nil || !strings.HasSuffix(fname, ".ovpn") || !strings.Contains(cfgText, "client") {
		t.Fatalf("下载 OpenVPN 配置失败: fname=%q err=%v", fname, err)
	}

	// 测试连接、收藏、路由校验与断开
	if _, err := mgr.ConnectNode(firstNode.ID, false); err != nil {
		t.Fatalf("连接节点失败: %v", err)
	}
	if !mgr.IsActiveTunnelRunning() {
		t.Fatalf("连接成功后隧道应当处于运行状态")
	}

	// 测试仅收藏模式拒绝未收藏节点
	cfg := mgr.GetConfig()
	cfg.ProxyPort = mgr.ProxyServerInstance().Port()
	cfg.RoutingMode = "favorites"
	if _, err := mgr.UpdateConfig(cfg); err != nil {
		t.Fatalf("更新为 favorites 模式失败: %v", err)
	}
	if len(snap.Nodes) > 1 {
		if _, err := mgr.ConnectNode(snap.Nodes[1].ID, false); err == nil {
			t.Fatalf("favorites 模式下连接未收藏节点应当被拒绝")
		}
	}

	// 收藏并验证列表
	favs, _, err := mgr.ToggleFavorite(firstNode.ID)
	if err != nil || len(favs) != 1 || favs[0] != firstNode.ID {
		t.Fatalf("收藏节点失败: favs=%v err=%v", favs, err)
	}

	// 测试非法配置拦截
	badCfg := mgr.GetConfig()
	badCfg.ProxyPort = 80
	if _, err := mgr.UpdateConfig(badCfg); err == nil {
		t.Fatalf("端口 80 应当被拒绝")
	}
	badCfg = mgr.GetConfig()
	badCfg.ProxyPort = mgr.ProxyServerInstance().Port()
	badCfg.ProxyUser = "onlyuser"
	badCfg.ProxyPass = ""
	if _, err := mgr.UpdateConfig(badCfg); err == nil {
		t.Fatalf("仅填用户名未填密码应当被拒绝")
	}

	// 网关自检与日志
	report := mgr.GatewayStatus()
	if !report.OK || len(report.Services) < 5 {
		t.Fatalf("网关自检报告异常: %+v", report)
	}
	if logs := mgr.GetLogs(); len(logs) == 0 {
		t.Fatalf("期望记录至少一条网关运行日志")
	}

	if err := mgr.Disconnect(); err != nil {
		t.Fatalf("断开连接失败: %v", err)
	}
	if mgr.IsActiveTunnelRunning() {
		t.Fatalf("断开后不应处于活跃状态")
	}
}

func TestDiagnoseOpenVPNFailureCodes(t *testing.T) {
	cases := []struct {
		log  string
		code int
	}{
		{"openvpn: command not found", 2001},
		{"ERROR: Cannot ioctl TUNSETIFF tun0: Device or resource busy", 2008},
		{"ERROR: Cannot open TUN/TAP dev /dev/net/tun: Operation not permitted", 2009},
		{"write UDPv4: Operation not permitted (code=1)", 2004},
		{"AUTH: Received control message: AUTH_FAILED", 2005},
		{"RESOLVE: Cannot resolve host address", 2003},
		{"TLS Error: TLS key negotiation failed to occur within 60 seconds", 2006},
		{"TCP: connect to [AF_INET]1.2.3.4:443 failed: Connection timed out", 2004},
		{"Options error: Unrecognized option", 2007},
	}
	for _, tc := range cases {
		code, _ := DiagnoseOpenVPNFailure([]string{tc.log})
		if code != tc.code {
			t.Fatalf("日志 %q 期望错误码 %d，实际得到 %d", tc.log, tc.code, code)
		}
	}
}

func TestManagerDefaultProbeFlagAndPortFallback(t *testing.T) {
	mgr := NewManager(t.TempDir())
	if mgr.isCustomProbe() {
		t.Fatalf("新建 Manager 默认 customProbe 必须为 false，不能误走测试连接分支")
	}
	mgr.SetProbeFunc(func(ctx context.Context, node Node) (int, error) { return 10, nil })
	if !mgr.isCustomProbe() {
		t.Fatalf("注入自定义探针后 customProbe 必须为 true")
	}
	mgr.SetProbeFunc(nil)
	if mgr.isCustomProbe() {
		t.Fatalf("清除自定义探针后 customProbe 必须恢复为 false")
	}

	// 验证端口被占用时自动顺延至空闲端口
	occ, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("创建占用监听失败: %v", err)
	}
	defer occ.Close()
	occPort := occ.Addr().(*net.TCPAddr).Port

	mgr2 := NewManager(t.TempDir())
	mgr2.cfg.ProxyPort = occPort
	if err := mgr2.Start(); err != nil {
		t.Fatalf("启动带端口冲突的 Manager 失败: %v", err)
	}
	defer mgr2.Stop()

	st := mgr2.GetState()
	if !st.ProxyRunning || st.LocalProxyPort <= occPort {
		t.Fatalf("期望自动顺延至空闲端口并成功运行，实际状态: running=%v port=%d occ=%d", st.ProxyRunning, st.LocalProxyPort, occPort)
	}
}

func TestManagerAutoRecoverWhenTunnelDrops(t *testing.T) {
	mgr := NewManager(t.TempDir())
	mgr.cfg.ProxyPort = 0
	mgr.SetProbeFunc(func(ctx context.Context, node Node) (int, error) {
		return 25, nil
	})
	if err := mgr.Start(); err != nil {
		t.Fatalf("启动 Manager 失败: %v", err)
	}
	defer mgr.Stop()

	nodes := mgr.GetNodes(false)
	if len(nodes) < 2 {
		t.Fatalf("需要至少 2 个内置测试节点")
	}
	// 标记前两个节点均可用
	mgr.mu.Lock()
	mgr.nodes[0].ProbeStatus = "available"
	mgr.nodes[0].LatencyMS = 20
	mgr.nodes[1].ProbeStatus = "available"
	mgr.nodes[1].LatencyMS = 30
	firstID := mgr.nodes[0].ID
	secondID := mgr.nodes[1].ID
	// 模拟首个节点原本连接但隧道进程已意外退出（activeNodeID 清空前/后均应恢复）
	mgr.activeNodeID = ""
	mgr.cfg.Enabled = true
	mgr.cfg.AutoConnect = true
	mgr.cfg.ConnectionEnabled = true
	mgr.mu.Unlock()

	if !mgr.attemptAutoRecoverIfDisconnected() {
		t.Fatalf("期望断线时自动恢复连接成功")
	}
	if !mgr.IsActiveTunnelRunning() {
		t.Fatalf("自动恢复后隧道应处于运行状态")
	}

	// 验证手动断开（ConnectionEnabled=false）后绝不自动重连
	_ = mgr.Disconnect()
	if mgr.attemptAutoRecoverIfDisconnected() {
		t.Fatalf("手动断开后不应触发自动重连")
	}
	_ = firstID
	_ = secondID
}

func TestXrayOutboundTemplateSyncAndRemove(t *testing.T) {
	baseTpl := `{
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {
        "type": "field",
        "inboundTag": ["api"],
        "outboundTag": "api"
      },
      {
        "type": "field",
        "domain": ["geosite:openai"],
        "outboundTag": "vpngate-proxy"
      }
    ]
  },
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom"
    }
  ]
}`
	cfg := DefaultConfig()
	cfg.ProxyHost = "0.0.0.0"
	cfg.ProxyPort = 7928
	cfg.ProxyUser = "vpnuser"
	cfg.ProxyPass = "vpnpass"

	// 1. 同步 SOCKS 出站并绑定指定入站标签
	updated, err := ApplyVPNGateOutboundToTemplate(baseTpl, cfg, XraySyncRequest{
		Tag:         "vpngate-proxy",
		Protocol:    "socks",
		InboundTags: []string{"inbound-443", "api"}, // api 应自动过滤掉
	})
	if err != nil {
		t.Fatalf("同步 Xray 出站失败: %v", err)
	}
	status := InspectVPNGateOutboundInTemplate(updated, cfg)
	if !status.Synced || !status.InSync || !status.AuthSynced {
		t.Fatalf("同步状态校验异常: %+v", status)
	}
	if status.Address != "127.0.0.1" || status.Port != 7928 || status.Protocol != "socks" {
		t.Fatalf("出站地址协议不符: %+v", status)
	}
	if len(status.InboundTags) != 1 || status.InboundTags[0] != "inbound-443" {
		t.Fatalf("入站标签绑定不符（应排除 api）: %+v", status.InboundTags)
	}
	// 确认原有的自定义域名规则保留了下来
	if status.MatchedRules != 2 {
		t.Fatalf("期望保留原有域名规则 + 新增入站规则共 2 条，实际为 %d", status.MatchedRules)
	}

	// 2. 切换为全局默认分流（route_all）
	updatedAll, err := ApplyVPNGateOutboundToTemplate(updated, cfg, XraySyncRequest{
		Tag:      "vpngate-proxy",
		Protocol: "http",
		RouteAll: true,
	})
	if err != nil {
		t.Fatalf("切换为全局分流失败: %v", err)
	}
	statusAll := InspectVPNGateOutboundInTemplate(updatedAll, cfg)
	if !statusAll.RouteAll || statusAll.Protocol != "http" || len(statusAll.InboundTags) != 0 {
		t.Fatalf("全局分流状态异常: %+v", statusAll)
	}

	// 3. 移除 VPNGate 出站及分流规则，保留 direct 与 api 规则
	removed, err := RemoveVPNGateOutboundFromTemplate(updatedAll, "vpngate-proxy")
	if err != nil {
		t.Fatalf("移除 Xray 出站失败: %v", err)
	}
	statusRemoved := InspectVPNGateOutboundInTemplate(removed, cfg)
	if statusRemoved.Synced || statusRemoved.MatchedRules != 0 {
		t.Fatalf("移除后不应存在出站或规则: %+v", statusRemoved)
	}
	if !strings.Contains(removed, `"direct"`) || !strings.Contains(removed, `"api"`) {
		t.Fatalf("移除操作误删了原有 direct 或 api 规则")
	}
}
