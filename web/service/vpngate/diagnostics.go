package vpngate

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// DiagnoseAPIFailure 诊断官方 VPNGate 订阅 API 拉取失败的根因（错误码 1006-1010）
func DiagnoseAPIFailure(apiURL string) (int, string) {
	if apiURL == "" {
		apiURL = DefaultAPIURL
	}
	domain := "www.vpngate.net"
	port := 443
	if parsed, err := url.Parse(apiURL); err == nil {
		if parsed.Hostname() != "" {
			domain = parsed.Hostname()
		}
		if parsed.Port() != "" {
			if p, err := strconv.Atoi(parsed.Port()); err == nil {
				port = p
			}
		} else if parsed.Scheme == "http" {
			port = 80
		}
	}

	dnsOK := false
	for _, testDomain := range []string{"api.ipify.org", "dns.google", "one.one.one.one"} {
		if addrs, err := net.LookupHost(testDomain); err == nil && len(addrs) > 0 {
			dnsOK = true
			break
		}
	}

	apiAddrs, err := net.LookupHost(domain)
	if err != nil || len(apiAddrs) == 0 {
		if !dnsOK {
			return 1006, "[ERR_LOCAL_DNS_BROKEN] 本地 DNS 解析器完全失效，无法解析任何外部域名，请检查 /etc/resolv.conf 与外网连接。"
		}
		return 1007, fmt.Sprintf("[ERR_API_DOMAIN_BLOCKED] 解析 API 域名 %s 失败，但其他外部域名正常，可能遭遇 DNS 污染或防火墙拦截。", domain)
	}

	apiIP := apiAddrs[0]
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(apiIP, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		extOK := false
		for _, target := range []string{"8.8.8.8:53", "1.1.1.1:53", "[2001:4860:4860::8888]:53", "[2606:4700:4700::1111]:53"} {
			if c, e := net.DialTimeout("tcp", target, 3*time.Second); e == nil {
				_ = c.Close()
				extOK = true
				break
			}
		}
		if extOK {
			return 1008, fmt.Sprintf("[ERR_API_IP_BLOCKED_OR_DOWN] 外网连通但无法建立到 %s (%s:%d) 的 TCP 连接，可能被网络拦截或官方接口暂时不可达。", domain, apiIP, port)
		}
		return 1009, "[ERR_VPS_OUTBOUND_BLOCKED] 服务器完全断网（IPv4/IPv6 外部测试均不可达），请检查宿主机网络配置。"
	}
	_ = conn.Close()
	return 1010, "[ERR_API_TLS_INTERFERENCE] 可建立 TCP 连接但 HTTPS/TLS 请求失败或超时，可能存在 SNI 干扰或证书校验问题。"
}

// DiagnoseOpenVPNFailure 根据 OpenVPN 日志尾部识别握手失败原因（错误码 2001-2010）
func DiagnoseOpenVPNFailure(logTail []string) (int, string) {
	joined := strings.ToLower(strings.Join(logTail, "\n"))
	detail := extractOpenVPNErrorDetail(logTail)
	withDetail := func(msg string) string {
		if detail != "" {
			return msg + "（原始日志: " + detail + "）"
		}
		return msg
	}

	switch {
	case strings.Contains(joined, "command not found") || strings.Contains(joined, "executable file not found"):
		return 2001, "[ERR_OVPN_CMD_NOT_FOUND] 未找到 openvpn 命令，请安装 OpenVPN 软件包。"
	case strings.Contains(joined, "device or resource busy"):
		return 2008, withDetail("[ERR_OVPN_TUN_BUSY] 虚拟网卡 tun0 已被其他进程占用，请检查是否运行了旧版 aimilivpn 或残留 openvpn 进程")
	case strings.Contains(joined, "cannot allocate tun") ||
		strings.Contains(joined, "cannot open tun/tap dev") ||
		strings.Contains(joined, "cannot ioctl") ||
		strings.Contains(joined, "dev/net/tun"):
		return 2009, withDetail("[ERR_OVPN_TUN_NOT_AVAILABLE] 无法创建或访问虚拟网卡 (/dev/net/tun)，请确认已加载 tun 模块且具备 root / NET_ADMIN 权限")
	case strings.Contains(joined, "write udp") && strings.Contains(joined, "operation not permitted"):
		return 2004, withDetail("[ERR_OVPN_NODE_UNREACHABLE] UDP 出站数据包被本机防火墙拦截，请换用 TCP 节点或检查防火墙出站规则")
	case strings.Contains(joined, "auth_failed") || strings.Contains(joined, "authentication failed"):
		return 2005, withDetail("[ERR_OVPN_AUTH_FAILED] OpenVPN 身份验证失败，该公共节点可能已限制或失效")
	case strings.Contains(joined, "cannot resolve host address") || strings.Contains(joined, "resolve: host name"):
		return 2003, withDetail("[ERR_OVPN_DNS_RESOLVE] 节点服务器域名解析失败")
	case strings.Contains(joined, "tls error: tls key negotiation failed") || strings.Contains(joined, "tls error: tls handshake failed"):
		return 2006, withDetail("[ERR_OVPN_TLS_BLOCKED] TLS 握手超时/失败，可能是链路丢包严重或 OpenVPN 特征被网络干扰")
	case strings.Contains(joined, "connection timed out") || strings.Contains(joined, "timeout"):
		return 2004, withDetail("[ERR_OVPN_NODE_UNREACHABLE] 节点连接超时，远端可能已离线或端口不可达")
	case strings.Contains(joined, "connection refused"):
		return 2004, withDetail("[ERR_OVPN_NODE_UNREACHABLE] 节点主动拒绝连接")
	case strings.Contains(joined, "permission denied") || strings.Contains(joined, "root privileges") || strings.Contains(joined, "need root"):
		return 2002, withDetail("[ERR_OVPN_PERMISSION_DENIED] 权限不足，运行 OpenVPN 隧道需要 root 或 CAP_NET_ADMIN 权限")
	case strings.Contains(joined, "options error"):
		return 2007, withDetail("[ERR_OVPN_ROUTE_NOPULL] OpenVPN 配置选项冲突，当前版本不支持该节点的推送参数")
	default:
		return 2010, withDetail("[ERR_OVPN_UNKNOWN] OpenVPN 连接握手异常，请查看网关运行日志")
	}
}

// extractOpenVPNErrorDetail 从 OpenVPN 日志尾部提取最具诊断价值的一条原始错误行
func extractOpenVPNErrorDetail(logTail []string) string {
	for i := len(logTail) - 1; i >= 0; i-- {
		line := strings.TrimSpace(logTail[i])
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "error") ||
			strings.Contains(lower, "fatal") ||
			strings.Contains(lower, "cannot") ||
			strings.Contains(lower, "failed") ||
			strings.Contains(lower, "busy") ||
			strings.Contains(lower, "denied") ||
			strings.Contains(lower, "not permitted") {
			if len(line) > 180 {
				return line[:180] + "..."
			}
			return line
		}
	}
	return ""
}

// DiagnoseEnvironment 检测 Linux 主机运行环境（TUN 设备、openvpn、IPv4 转发、rp_filter、防火墙策略）
func DiagnoseEnvironment() []GatewayServiceItem {
	items := make([]GatewayServiceItem, 0, 5)

	// 1. OpenVPN 二进制
	if binPath, err := exec.LookPath("openvpn"); err == nil {
		items = append(items, GatewayServiceItem{
			Name:    "OpenVPN 程序",
			Status:  "running",
			Details: "已就绪: " + binPath,
		})
	} else {
		items = append(items, GatewayServiceItem{
			Name:    "OpenVPN 程序",
			Status:  "stopped",
			Details: "未检测到 openvpn",
			Error:   "[错误代码 2001] 系统中未安装 openvpn，无法建立 VPNGate 隧道。",
		})
	}

	if runtime.GOOS != "linux" {
		items = append(items, GatewayServiceItem{
			Name:    "TUN / 策略路由环境",
			Status:  "warning",
			Details: "当前系统: " + runtime.GOOS,
			Error:   "仅 Linux 系统支持 /dev/net/tun 与 ip rule 策略路由；当前平台仅可使用节点管理与本地代理框架。",
		})
		return items
	}

	// 2. /dev/net/tun 检测
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		items = append(items, GatewayServiceItem{
			Name:    "TUN 虚拟网卡设备",
			Status:  "stopped",
			Details: "/dev/net/tun 不存在",
			Error:   "[错误代码 3009] 未检测到 /dev/net/tun，请执行 modprobe tun 或在容器配置中挂载设备。",
		})
	} else if f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0); err != nil {
		items = append(items, GatewayServiceItem{
			Name:    "TUN 虚拟网卡设备",
			Status:  "warning",
			Details: "/dev/net/tun 存在但无读写权限",
			Error:   "[错误代码 3010] 当前进程无权读写 /dev/net/tun，请以 root 权限或赋予 CAP_NET_ADMIN 运行。",
		})
	} else {
		_ = f.Close()
		items = append(items, GatewayServiceItem{
			Name:    "TUN 虚拟网卡设备",
			Status:  "running",
			Details: "/dev/net/tun 读写正常",
		})
	}

	// 3. IPv4 转发检测
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		val := strings.TrimSpace(string(raw))
		if val == "0" {
			items = append(items, GatewayServiceItem{
				Name:    "IPv4 流量转发",
				Status:  "warning",
				Details: "net.ipv4.ip_forward = 0",
				Error:   "[错误代码 3001] 建议开启 net.ipv4.ip_forward=1 以避免部分场景下的隧道转发受阻。",
			})
		} else {
			items = append(items, GatewayServiceItem{
				Name:    "IPv4 流量转发",
				Status:  "running",
				Details: "net.ipv4.ip_forward = " + val,
			})
		}
	}

	// 4. 反向路径过滤 rp_filter 检测
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter"); err == nil {
		val := strings.TrimSpace(string(raw))
		if val == "1" {
			items = append(items, GatewayServiceItem{
				Name:    "反向路径过滤 (rp_filter)",
				Status:  "warning",
				Details: "all.rp_filter = 1（严格模式）",
				Error:   "[错误代码 3008] 严格 rp_filter 可能导致 tun0 策略路由回包被丢弃，建议设为 2（松散模式）或 0。",
			})
		} else {
			items = append(items, GatewayServiceItem{
				Name:    "反向路径过滤 (rp_filter)",
				Status:  "running",
				Details: "all.rp_filter = " + val,
			})
		}
	}

	// 5. iptables 默认出站策略检测
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "iptables", "-S").Output(); err == nil {
		text := string(out)
		if strings.Contains(text, "-P OUTPUT DROP") {
			items = append(items, GatewayServiceItem{
				Name:    "本机防火墙策略",
				Status:  "warning",
				Details: "iptables OUTPUT 默认为 DROP",
				Error:   "[错误代码 3007] OUTPUT 默认丢弃策略可能阻断 OpenVPN 出站与节点探测。",
			})
		} else {
			items = append(items, GatewayServiceItem{
				Name:    "本机防火墙策略",
				Status:  "running",
				Details: "未检测到阻断性的 iptables 默认策略",
			})
		}
	}

	return items
}

// MeasureTCPLatencyMS 测量目标主机端口的 TCP 握手延迟（毫秒），支持可选物理网卡绑定
func MeasureTCPLatencyMS(host string, port int, physicalDev string) int {
	if !ValidRemoteHost(host) || port < 1 || port > 65535 {
		return 0
	}
	started := time.Now()
	dialer := &net.Dialer{
		Timeout: 4 * time.Second,
		Control: bindSocketToDevice(physicalDev),
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return 0
	}
	_ = conn.Close()
	ms := int(time.Since(started).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}
