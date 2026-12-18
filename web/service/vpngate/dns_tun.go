package vpngate

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type tunDNSCacheEntry struct {
	ip        string
	expiresAt time.Time
}

var (
	tunDNSCacheMu sync.RWMutex
	tunDNSCache   = make(map[string]tunDNSCacheEntry)
)

// ClearTunDNSCache 清空经由 tun0 解析的域名缓存（切换 VPNGate 节点时调用，避免 GeoDNS 粘滞）
func ClearTunDNSCache() {
	tunDNSCacheMu.Lock()
	tunDNSCache = make(map[string]tunDNSCacheEntry)
	tunDNSCacheMu.Unlock()
}

func getTunDNSCache(key string) (string, bool) {
	tunDNSCacheMu.RLock()
	entry, ok := tunDNSCache[key]
	tunDNSCacheMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return "", false
	}
	return entry.ip, true
}

func setTunDNSCache(key, ip string) {
	tunDNSCacheMu.Lock()
	if len(tunDNSCache) >= 2048 {
		now := time.Now()
		for k, v := range tunDNSCache {
			if now.After(v.expiresAt) {
				delete(tunDNSCache, k)
			}
		}
		if len(tunDNSCache) >= 2048 {
			for k := range tunDNSCache {
				delete(tunDNSCache, k)
				break
			}
		}
	}
	tunDNSCache[key] = tunDNSCacheEntry{
		ip:        ip,
		expiresAt: time.Now().Add(120 * time.Second),
	}
	tunDNSCacheMu.Unlock()
}

// BuildDNSQuery 构造标准 RFC 1035 DNS 查询报文（支持 A=1 与 AAAA=28）
func BuildDNSQuery(host string, qtype uint16) ([]byte, [2]byte, error) {
	var txID [2]byte
	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !ValidRemoteHost(hostname) {
		return nil, txID, fmt.Errorf("无效的查询域名: %s", host)
	}
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}

	var qname []byte
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, txID, fmt.Errorf("无效的 DNS 标签长度: %s", label)
		}
		qname = append(qname, byte(len(label)))
		qname = append(qname, label...)
	}
	qname = append(qname, 0x00)

	// Header(12B): ID + RD(0x0100) + QDCOUNT(1) + AN/NS/AR(0)
	packet := make([]byte, 0, 12+len(qname)+4)
	packet = append(packet, txID[0], txID[1])
	packet = append(packet, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	packet = append(packet, qname...)
	packet = binary.BigEndian.AppendUint16(packet, qtype)
	packet = binary.BigEndian.AppendUint16(packet, 1) // IN
	return packet, txID, nil
}

// ReadDNSName 解析 DNS 报文中的压缩域名，防范恶意压缩指针循环
func ReadDNSName(packet []byte, offset int) (string, int, error) {
	var labels []string
	resume := -1
	for range 128 {
		if offset >= len(packet) {
			return "", 0, errors.New("DNS 报文越界")
		}
		length := int(packet[offset])
		if length == 0 {
			next := offset + 1
			if resume >= 0 {
				next = resume
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		}
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(packet) {
				return "", 0, errors.New("DNS 压缩指针截断")
			}
			pointer := ((length & 0x3F) << 8) | int(packet[offset+1])
			if pointer >= offset {
				return "", 0, errors.New("非法的前向或循环 DNS 压缩指针")
			}
			if resume < 0 {
				resume = offset + 2
			}
			offset = pointer
			continue
		}
		if length > 63 || offset+1+length > len(packet) {
			return "", 0, errors.New("无效的 DNS 标签")
		}
		offset++
		labels = append(labels, string(packet[offset:offset+length]))
		offset += length
	}
	return "", 0, errors.New("DNS 域名过长")
}

// ParseDNSResponse 解析 DNS UDP 响应，跟踪 CNAME 链并返回首个匹配的 A/AAAA IP 字符串
func ParseDNSResponse(resp []byte, expectedHost string, expectedTxID [2]byte, qtype uint16) (string, error) {
	if len(resp) < 12 {
		return "", errors.New("DNS 响应过短")
	}
	if resp[0] != expectedTxID[0] || resp[1] != expectedTxID[1] {
		return "", errors.New("DNS 事务 ID 不匹配")
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 {
		return "", errors.New("DNS 问题段数量异常")
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	// 必须为标准响应、未截断、无错误码（RCODE=0）
	if flags&0x8000 == 0 || flags&0x7A0F != 0 {
		return "", fmt.Errorf("DNS 响应状态异常: flags=0x%04x", flags)
	}

	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(expectedHost), "."))
	name, offset, err := ReadDNSName(resp, 12)
	if err != nil {
		return "", err
	}
	if name != hostname || offset+4 > len(resp) {
		return "", errors.New("DNS 响应问题域名不匹配")
	}
	if binary.BigEndian.Uint16(resp[offset:offset+2]) != qtype || binary.BigEndian.Uint16(resp[offset+2:offset+4]) != 1 {
		return "", errors.New("DNS 响应查询类型不匹配")
	}
	offset += 4

	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	addresses := make(map[string]string)
	aliases := make(map[string]string)

	for range ancount {
		ansName, next, err := ReadDNSName(resp, offset)
		if err != nil {
			return "", err
		}
		offset = next
		if offset+10 > len(resp) {
			return "", errors.New("DNS 回答头部截断")
		}
		ansType := binary.BigEndian.Uint16(resp[offset : offset+2])
		ansClass := binary.BigEndian.Uint16(resp[offset+2 : offset+4])
		rdlen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
		offset += 10
		end := offset + rdlen
		if end > len(resp) {
			return "", errors.New("DNS 回答数据越界")
		}
		if ansClass == 1 {
			if ansType == qtype && ((qtype == 1 && rdlen == 4) || (qtype == 28 && rdlen == 16)) {
				if _, exists := addresses[ansName]; !exists {
					if ip, ok := netip.AddrFromSlice(resp[offset:end]); ok {
						addresses[ansName] = ip.String()
					}
				}
			} else if ansType == 5 { // CNAME
				alias, after, err := ReadDNSName(resp, offset)
				if err == nil && after == end {
					aliases[ansName] = alias
				}
			}
		}
		offset = end
	}

	cur := hostname
	seen := make(map[string]struct{})
	for {
		if _, dup := seen[cur]; dup {
			break
		}
		if ip, ok := addresses[cur]; ok {
			return ip, nil
		}
		nextAlias, ok := aliases[cur]
		if !ok {
			break
		}
		seen[cur] = struct{}{}
		cur = nextAlias
	}
	return "", errors.New("DNS 响应未包含目标地址记录")
}

// QueryDNSOverInterface 通过绑定指定网卡的 UDP 套接字执行 DNS 查询，防止经宿主机默认路由发生 DNS 泄露
func QueryDNSOverInterface(ctx context.Context, host string, qtype uint16, dnsServer string, iface string, timeout time.Duration) (string, error) {
	dnsAddr, err := netip.ParseAddr(strings.TrimSpace(dnsServer))
	if err != nil {
		return "", fmt.Errorf("无效的 DNS 服务器地址: %s", dnsServer)
	}
	packet, txID, err := BuildDNSQuery(host, qtype)
	if err != nil {
		return "", err
	}
	network := "udp4"
	if dnsAddr.Is6() {
		network = "udp6"
	}
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: bindSocketToDevice(iface),
	}
	conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(dnsAddr.String(), "53"))
	if err != nil {
		return "", err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(packet); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	return ParseDNSResponse(buf[:n], host, txID, qtype)
}

// ResolveDNSOverInterface 解析域名为 IP：优先命中短时内存缓存，未命中时并发竞速查询所有 DNS 服务器，大幅降低首包延迟
func ResolveDNSOverInterface(ctx context.Context, host string, iface string, dnsServers string, timeout time.Duration) (string, error) {
	host = strings.TrimSpace(host)
	if strings.Contains(host, "%") {
		return "", errors.New("禁止包含区域标识的主机地址")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), nil
	}
	cacheKey := iface + "|" + strings.ToLower(strings.TrimSuffix(host, "."))
	if cached, ok := getTunDNSCache(cacheKey); ok {
		return cached, nil
	}
	if strings.TrimSpace(dnsServers) == "" {
		dnsServers = DefaultTunDNS
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	rawServers := strings.Split(dnsServers, ",")
	servers := make([]string, 0, 3)
	for _, s := range rawServers {
		srv := strings.TrimSpace(s)
		if srv != "" {
			servers = append(servers, srv)
			if len(servers) >= 3 {
				break
			}
		}
	}
	if len(servers) == 0 {
		servers = []string{"8.8.8.8", "1.1.1.1"}
	}

	// 优先并发竞速查询全部 DNS 的 A 记录，无结果时再并发查 AAAA 记录
	var lastErr error
	for _, qtype := range []uint16{1, 28} {
		ip, err := raceDNSQueries(ctx, host, qtype, servers, iface, timeout)
		if err == nil && ip != "" {
			setTunDNSCache(cacheKey, ip)
			return ip, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("通过虚拟网卡解析 DNS 失败")
	}
	return "", lastErr
}

func raceDNSQueries(ctx context.Context, host string, qtype uint16, servers []string, iface string, timeout time.Duration) (string, error) {
	raceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type result struct {
		ip  string
		err error
	}
	ch := make(chan result, len(servers))
	for _, srv := range servers {
		go func(dnsSrv string) {
			ip, err := QueryDNSOverInterface(raceCtx, host, qtype, dnsSrv, iface, timeout)
			ch <- result{ip: ip, err: err}
		}(srv)
	}

	var lastErr error
	for range servers {
		select {
		case res := <-ch:
			if res.err == nil && res.ip != "" {
				return res.ip, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-raceCtx.Done():
			return "", raceCtx.Err()
		}
	}
	return "", lastErr
}
