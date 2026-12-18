package vpngate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	reHTTPToken     = regexp.MustCompile(`^[!#$%&'*+.^_` + "`" + `|~0-9A-Za-z-]+$`)
	reHTTPReqCtrl   = regexp.MustCompile(`[\x00-\x20\x7f]`)
	reHTTPValCtrl   = regexp.MustCompile(`[\x00-\x08\x0a-\x1f\x7f]`)
	reContentLength = regexp.MustCompile(`^[0-9]{1,12}$`)
)

const (
	httpBadRequestResp = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	httpBadGatewayResp = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	httpProxyAuthResp  = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"3X-UI VPNGate Proxy\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
)

// DialTargetFunc 代理上游拨号函数签名，便于在生产环境走 tun0 并在测试中注入桩实现
type DialTargetFunc func(ctx context.Context, host string, port int) (net.Conn, error)

// ProxyServer 实现单端口复用的 HTTP / HTTPS CONNECT / SOCKS5 本地代理网关
type ProxyServer struct {
	mu           sync.RWMutex
	host         string
	port         int
	username     string
	password     string
	tunInterface string
	tunDNS       string
	maxConns     int
	dialFunc     DialTargetFunc
	logFunc      func(level, module, message string)

	listener net.Listener
	sem      chan struct{}
	running  atomic.Bool
	stopCh   chan struct{}
}

// NewProxyServer 创建新的本地代理网关实例
func NewProxyServer(host string, port int, username, password, tunIface, tunDNS string, maxConns int, logFn func(level, module, message string)) *ProxyServer {
	if host == "" {
		host = DefaultProxyHost
	}
	if port <= 0 {
		port = DefaultProxyPort
	}
	if tunIface == "" {
		tunIface = DefaultTunInterface
	}
	if tunDNS == "" {
		tunDNS = DefaultTunDNS
	}
	if maxConns <= 0 {
		maxConns = DefaultMaxProxyConnections
	}
	p := &ProxyServer{
		host:         host,
		port:         port,
		username:     username,
		password:     password,
		tunInterface: tunIface,
		tunDNS:       tunDNS,
		maxConns:     maxConns,
		sem:          make(chan struct{}, maxConns),
		logFunc:      logFn,
	}
	p.dialFunc = p.defaultDialTarget
	return p
}

// SetDialFunc 允许覆盖默认的上游拨号实现（主要用于单元测试）
func (p *ProxyServer) SetDialFunc(fn DialTargetFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if fn == nil {
		p.dialFunc = p.defaultDialTarget
	} else {
		p.dialFunc = fn
	}
}

// UpdateRuntimeConfig 热更新认证凭据与 DNS 配置（无需中断现有监听）
func (p *ProxyServer) UpdateRuntimeConfig(username, password, tunDNS string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.username = username
	p.password = password
	if strings.TrimSpace(tunDNS) != "" {
		p.tunDNS = tunDNS
	}
}

// Start 启动代理监听并在后台接受客户端连接
func (p *ProxyServer) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running.Load() {
		return nil
	}
	addr := net.JoinHostPort(p.host, strconv.Itoa(p.port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("监听本地代理地址 %s 失败: %w", addr, err)
	}
	p.listener = ln
	p.stopCh = make(chan struct{})
	p.running.Store(true)

	// 若端口传入 0（测试场景），回填实际分配端口
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		p.port = tcpAddr.Port
	}
	go p.acceptLoop(ln, p.stopCh)
	return nil
}

// Stop 优雅关闭代理监听器
func (p *ProxyServer) Stop() {
	p.mu.Lock()
	ln := p.listener
	stopCh := p.stopCh
	p.listener = nil
	p.stopCh = nil
	p.running.Store(false)
	p.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
}

// IsRunning 返回代理监听器当前是否在运行
func (p *ProxyServer) IsRunning() bool {
	return p.running.Load()
}

// Addr 返回当前实际监听的 host:port
func (p *ProxyServer) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return net.JoinHostPort(p.host, strconv.Itoa(p.port))
}

// Port 返回当前实际监听端口
func (p *ProxyServer) Port() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.port
}

// AuthEnabled 返回当前代理是否开启了用户名/密码认证
func (p *ProxyServer) AuthEnabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.username != "" && p.password != ""
}

func (p *ProxyServer) checkCredentials(user, pass string) bool {
	p.mu.RLock()
	expectedUser := p.username
	expectedPass := p.password
	p.mu.RUnlock()
	if expectedUser == "" && expectedPass == "" {
		return true
	}
	if expectedUser == "" || expectedPass == "" {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(expectedPass)) == 1
	return uOK && pOK
}

func (p *ProxyServer) log(level, msg string) {
	if p.logFunc != nil {
		p.logFunc(level, "Proxy", msg)
	}
}

func (p *ProxyServer) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			p.log("WARNING", fmt.Sprintf("代理接受连接异常: %v", err))
			time.Sleep(200 * time.Millisecond)
			continue
		}

		select {
		case p.sem <- struct{}{}:
		default:
			p.log("WARNING", fmt.Sprintf("本地代理并发连接数已达上限 %d，拒绝来自 %s 的连接", p.maxConns, conn.RemoteAddr()))
			_ = conn.Close()
			continue
		}

		go func(c net.Conn) {
			defer func() {
				<-p.sem
				_ = c.Close()
			}()
			p.handleClient(c)
		}(conn)
	}
}

func (p *ProxyServer) defaultDialTarget(ctx context.Context, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, errors.New("目标端口超出范围")
	}
	p.mu.RLock()
	iface := p.tunInterface
	dnsServers := p.tunDNS
	p.mu.RUnlock()

	resolvedIP, err := ResolveDNSOverInterface(ctx, host, iface, dnsServers, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("经由 %s 解析域名 %s 失败: %w", iface, host, err)
	}
	dialer := &net.Dialer{
		Timeout: 20 * time.Second,
		Control: bindSocketToDevice(iface),
	}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(resolvedIP, strconv.Itoa(port)))
}

func (p *ProxyServer) dialTarget(ctx context.Context, host string, port int) (net.Conn, error) {
	p.mu.RLock()
	fn := p.dialFunc
	p.mu.RUnlock()
	return fn(ctx, host, port)
}

func (p *ProxyServer) handleClient(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSOCKS5(conn)
		return
	}
	p.handleHTTP(conn, first[0])
}

func (p *ProxyServer) handleSOCKS5(conn net.Conn) {
	var nMethodsBuf [1]byte
	if _, err := io.ReadFull(conn, nMethodsBuf[:]); err != nil {
		return
	}
	methods := make([]byte, int(nMethodsBuf[0]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	if p.AuthEnabled() {
		if !bytes.Contains(methods, []byte{0x02}) {
			_, _ = conn.Write([]byte{0x05, 0xff})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		var authVer [1]byte
		if _, err := io.ReadFull(conn, authVer[:]); err != nil || authVer[0] != 0x01 {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		var ulen [1]byte
		if _, err := io.ReadFull(conn, ulen[:]); err != nil {
			return
		}
		ubuf := make([]byte, int(ulen[0]))
		if _, err := io.ReadFull(conn, ubuf); err != nil {
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(conn, plen[:]); err != nil {
			return
		}
		pbuf := make([]byte, int(plen[0]))
		if _, err := io.ReadFull(conn, pbuf); err != nil {
			return
		}
		if !p.checkCredentials(string(ubuf), string(pbuf)) {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if !bytes.Contains(methods, []byte{0x00}) {
			_, _ = conn.Write([]byte{0x05, 0xff})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return
		}
		dbuf := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(conn, dbuf); err != nil {
			return
		}
		host = string(dbuf)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if !ValidRemoteHost(host) || port < 1 || port > 65535 {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	upstream, err := p.dialTarget(ctx, host, port)
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	// 进入透明隧道转发阶段，取消握手短超时
	_ = conn.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	relayBidirectional(conn, upstream)
}

// ParseAuthorityHostPort 解析 HTTP Host / CONNECT 目标地址并做安全合法性校验
func ParseAuthorityHostPort(authority string, defaultPort int) (string, int, error) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return "", 0, errors.New("目标地址为空")
	}
	var host, portText string
	hasPort := false
	if strings.HasPrefix(authority, "[") {
		h, rest, found := strings.Cut(authority[1:], "]")
		if !found || (rest != "" && !strings.HasPrefix(rest, ":")) {
			return "", 0, errors.New("无效的 IPv6 地址格式")
		}
		addr, err := netip.ParseAddr(h)
		if err != nil || !addr.Is6() {
			return "", 0, errors.New("无效的 IPv6 地址")
		}
		host = h
		if rest != "" {
			portText = rest[1:]
			hasPort = true
		}
	} else if strings.Count(authority, ":") == 1 {
		host, portText, _ = strings.Cut(authority, ":")
		hasPort = true
	} else {
		host = authority
	}

	port := defaultPort
	if hasPort {
		if !rePortNumber.MatchString(portText) {
			return "", 0, errors.New("无效的目标端口")
		}
		parsedPort, err := strconv.Atoi(portText)
		if err != nil {
			return "", 0, errors.New("无效的目标端口")
		}
		port = parsedPort
	}
	if port < 1 || port > 65535 || !ValidRemoteHost(host) {
		return "", 0, errors.New("无效的目标主机或端口")
	}
	return host, port, nil
}

func parseHTTPBasicProxyAuth(headers map[string][]string) (string, string, bool) {
	vals := headers["proxy-authorization"]
	for _, val := range vals {
		scheme, token, found := strings.Cut(strings.TrimSpace(val), " ")
		if !found || !strings.EqualFold(scheme, "Basic") || strings.TrimSpace(token) == "" {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		if err != nil {
			return "", "", false
		}
		user, pass, ok := strings.Cut(string(decoded), ":")
		if !ok {
			return "", "", false
		}
		return user, pass, true
	}
	return "", "", false
}

func (p *ProxyServer) handleHTTP(conn net.Conn, firstByte byte) {
	br := bufio.NewReaderSize(io.MultiReader(bytes.NewReader([]byte{firstByte}), conn), 65536)
	var headerBuf bytes.Buffer
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			_, _ = conn.Write([]byte(httpBadRequestResp))
			return
		}
		headerBuf.Write(line)
		if headerBuf.Len() > 65536 {
			_, _ = conn.Write([]byte(httpBadRequestResp))
			return
		}
		if bytes.HasSuffix(headerBuf.Bytes(), []byte("\r\n\r\n")) {
			break
		}
	}

	headStr := string(bytes.TrimSuffix(headerBuf.Bytes(), []byte("\r\n\r\n")))
	lines := strings.Split(headStr, "\r\n")
	if len(lines) == 0 {
		_, _ = conn.Write([]byte(httpBadRequestResp))
		return
	}
	reqParts := strings.Split(lines[0], " ")
	if len(reqParts) != 3 {
		_, _ = conn.Write([]byte(httpBadRequestResp))
		return
	}
	method, target, version := reqParts[0], reqParts[1], reqParts[2]
	if !reHTTPToken.MatchString(method) || target == "" || reHTTPReqCtrl.MatchString(target) {
		_, _ = conn.Write([]byte(httpBadRequestResp))
		return
	}
	if version != "HTTP/1.0" && version != "HTTP/1.1" {
		_, _ = conn.Write([]byte(httpBadRequestResp))
		return
	}

	headers := make(map[string][]string)
	for _, line := range lines[1:] {
		key, val, ok := strings.Cut(line, ":")
		if !ok || !reHTTPToken.MatchString(key) || reHTTPValCtrl.MatchString(val) {
			_, _ = conn.Write([]byte(httpBadRequestResp))
			return
		}
		k := strings.ToLower(key)
		headers[k] = append(headers[k], strings.Trim(val, " \t"))
	}

	if p.AuthEnabled() {
		u, pw, ok := parseHTTPBasicProxyAuth(headers)
		if !ok || !p.checkCredentials(u, pw) {
			_, _ = conn.Write([]byte(httpProxyAuthResp))
			return
		}
	}

	// 处理 HTTPS CONNECT 隧道请求
	if method == "CONNECT" {
		host, port, err := ParseAuthorityHostPort(target, 443)
		if err != nil {
			_, _ = conn.Write([]byte(httpBadRequestResp))
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		upstream, err := p.dialTarget(ctx, host, port)
		cancel()
		if err != nil {
			_, _ = conn.Write([]byte(httpBadGatewayResp))
			return
		}
		defer upstream.Close()

		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		_ = upstream.SetDeadline(time.Time{})

		// 将 bufio 中已预读的剩余数据转发给上游
		if buffered := br.Buffered(); buffered > 0 {
			rest, _ := br.Peek(buffered)
			if len(rest) > 0 {
				if _, err := upstream.Write(rest); err != nil {
					return
				}
				_, _ = br.Discard(len(rest))
			}
		}
		relayBidirectional(conn, upstream)
		return
	}

	// 处理普通明文 HTTP 代理请求
	parsedURL, err := url.Parse(target)
	if err != nil {
		_, _ = conn.Write([]byte(httpBadRequestResp))
		return
	}
	var host string
	var port int
	if parsedURL.Scheme == "http" && parsedURL.Host != "" && parsedURL.User == nil {
		host, port, err = ParseAuthorityHostPort(parsedURL.Host, 80)
	} else if strings.HasPrefix(target, "/") && parsedURL.Host == "" && len(headers["host"]) == 1 {
		host, port, err = ParseAuthorityHostPort(headers["host"][0], 80)
	} else {
		err = errors.New("无效的 HTTP 目标地址")
	}
	if err != nil || parsedURL.Fragment != "" {
		_, _ = conn.Write([]byte(httpBadRequestResp))
		return
	}
	if _, hasTE := headers["transfer-encoding"]; hasTE {
		_, _ = conn.Write([]byte(httpBadRequestResp))
		return
	}

	contentLen := int64(0)
	clVals, hasCL := headers["content-length"]
	if hasCL {
		if len(clVals) != 1 || !reContentLength.MatchString(clVals[0]) {
			_, _ = conn.Write([]byte(httpBadRequestResp))
			return
		}
		contentLen, err = strconv.ParseInt(clVals[0], 10, 64)
		if err != nil || contentLen < 0 {
			_, _ = conn.Write([]byte(httpBadRequestResp))
			return
		}
	}

	skipHeaders := map[string]struct{}{
		"host": {}, "connection": {}, "proxy-connection": {},
		"proxy-authorization": {}, "proxy-authenticate": {},
		"keep-alive": {}, "te": {}, "trailer": {}, "upgrade": {},
		"expect": {}, "content-length": {},
	}
	for _, v := range headers["connection"] {
		for _, item := range strings.Split(v, ",") {
			if name := strings.ToLower(strings.TrimSpace(item)); name != "" {
				skipHeaders[name] = struct{}{}
			}
		}
	}

	reqPath := parsedURL.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	if parsedURL.RawQuery != "" {
		reqPath += "?" + parsedURL.RawQuery
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != 80 {
		authority = fmt.Sprintf("%s:%d", authority, port)
	}

	var out bytes.Buffer
	fmt.Fprintf(&out, "%s %s %s\r\n", method, reqPath, version)
	fmt.Fprintf(&out, "Host: %s\r\n", authority)
	out.WriteString("Connection: close\r\n")
	for k, vals := range headers {
		if _, skip := skipHeaders[k]; skip {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&out, "%s: %s\r\n", k, v)
		}
	}
	if hasCL {
		fmt.Fprintf(&out, "Content-Length: %d\r\n", contentLen)
	}
	out.WriteString("\r\n")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	upstream, err := p.dialTarget(ctx, host, port)
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte(httpBadGatewayResp))
		return
	}
	defer upstream.Close()

	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	_ = upstream.SetDeadline(time.Now().Add(120 * time.Second))

	if _, err := upstream.Write(out.Bytes()); err != nil {
		return
	}
	if contentLen > 0 {
		if exp := headers["expect"]; len(exp) == 1 && strings.EqualFold(exp[0], "100-continue") {
			_, _ = conn.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
		}
		if _, err := io.CopyN(upstream, br, contentLen); err != nil {
			return
		}
	}
	_, _ = io.Copy(conn, upstream)
}

// relayBidirectional 在客户端与上游隧道之间执行双向流转发并优雅半关闭
func relayBidirectional(left, right net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go pipe(right, left)
	go pipe(left, right)
	wg.Wait()
}
