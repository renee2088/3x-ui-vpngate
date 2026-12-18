package vpngate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reDatacenterProvider = regexp.MustCompile(`(?i)(?:\b(?:cloud|colo|colocation|data[ -]?center|hosting|servers?|vps)\b|softether)`)
	reASNNumber          = regexp.MustCompile(`(?i)^(?:AS)?(\d{1,10})(?:\s|$)`)
)

// IPIntelEngine 负责公网 IP 的归属、ASN 与住宅/机房/移动网络类型分析，带 7 天本地持久化缓存与接口冷却保护
type IPIntelEngine struct {
	mu          sync.RWMutex
	cacheFile   string
	batchURL    string
	httpClient  *http.Client
	cooldowns   map[string]time.Time
	asnCache    map[string]asnCacheItem
	stopCh      <-chan struct{}
	ipqueryBase string
	ipapiBase   string
	ipverseBase string
}

type asnCacheItem struct {
	category  string
	expiresAt time.Time
}

// NewIPIntelEngine 创建 IP 归属与分类引擎
func NewIPIntelEngine(dataDir string, stopCh <-chan struct{}) *IPIntelEngine {
	return &IPIntelEngine{
		cacheFile:   filepath.Join(dataDir, "ip_cache.json"),
		batchURL:    strings.TrimSpace(os.Getenv("VPNGATE_IP_BATCH_URL")),
		httpClient:  &http.Client{Timeout: 5 * time.Second},
		cooldowns:   make(map[string]time.Time),
		asnCache:    make(map[string]asnCacheItem),
		stopCh:      stopCh,
		ipqueryBase: "https://api.ipquery.io",
		ipapiBase:   "https://api.ipapi.is",
		ipverseBase: "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as",
	}
}

// PublicIP 校验并规范化公网单播 IP（排除内网、回环、链路本地、多播与 Zone ID）
func PublicIP(value string) string {
	v := strings.TrimSpace(value)
	if v == "" || strings.Contains(v, "%") {
		return ""
	}
	addr, err := netip.ParseAddr(v)
	if err != nil {
		return ""
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || !addr.IsGlobalUnicast() {
		return ""
	}
	return addr.String()
}

// ClassificationConfidence 根据分类依据返回置信度等级
func ClassificationConfidence(reason string) string {
	switch reason {
	case "mobile_flag", "hosting_flag", "secondary_datacenter", "secondary_mobile":
		return "high"
	case "asn_isp", "asn_hosting":
		return "medium"
	default:
		return "low"
	}
}

// ClassifyIPType 基于批量接口字段判断 IP 类型，避免把普通 VPN/代理直接误判为机房
func ClassifyIPType(mobile, hosting, proxy bool, isp, org, asText, asName string) (string, string) {
	if mobile {
		return "mobile", "mobile_flag"
	}
	if hosting {
		return "hosting", "hosting_flag"
	}
	providerText := strings.TrimSpace(strings.Join([]string{isp, org, asText, asName}, " "))
	if providerText == "" {
		return "unknown", "missing_provider_data"
	}
	if proxy && reDatacenterProvider.MatchString(providerText) {
		return "hosting", "proxy_provider_datacenter"
	}
	return "unknown", "network_type_unconfirmed"
}

// ParseIPReport 解析 ipquery.io 或 ipapi.is 返回的 JSON 响应
func ParseIPReport(ip string, data map[string]any, source string) *IPCacheEntry {
	if data == nil {
		return nil
	}
	if _, hasErr := data["error"]; hasErr && data["error"] != nil && data["error"] != false && data["error"] != "" {
		return nil
	}
	if isBogon, ok := data["is_bogon"].(bool); ok && isBogon {
		return nil
	}
	if PublicIP(asString(data["ip"])) != ip {
		return nil
	}

	var owner, asn string
	var risk, location map[string]any

	if source == "ipquery.io" {
		netMap := asMap(data["isp"])
		owner = firstNonEmpty(asString(netMap["org"]), asString(netMap["isp"]))
		asn = asString(netMap["asn"])
		risk = asMap(data["risk"])
		location = asMap(data["location"])
	} else {
		if compMap := asMap(data["company"]); compMap != nil {
			owner = asString(compMap["name"])
		} else {
			owner = asString(data["company"])
		}
		if asnMap := asMap(data["asn"]); asnMap != nil {
			asn = asString(asnMap["asn"])
			if owner == "" {
				owner = firstNonEmpty(asString(asnMap["org"]), asString(asnMap["descr"]))
			}
		} else {
			asn = asString(data["asn"])
		}
		risk = data
		if locMap := asMap(data["location"]); locMap != nil {
			location = locMap
		} else {
			location = data
		}
	}

	placeParts := uniqueNonEmpty(
		asString(location["country"]),
		firstNonEmpty(asString(location["state"]), asString(location["region"])),
		asString(location["city"]),
	)
	place := strings.Join(placeParts, " · ")

	kind, reason := "unknown", "network_type_unconfirmed"
	if asBool(risk["is_mobile"]) {
		kind, reason = "mobile", "secondary_mobile"
	} else if asBool(risk["is_datacenter"]) {
		kind, reason = "hosting", "secondary_datacenter"
	}

	owner = strings.TrimSpace(owner)
	asn = strings.TrimSpace(asn)
	countryCode := strings.ToUpper(strings.TrimSpace(asString(location["country_code"])))
	if owner == "" && asn == "" && place == "" && countryCode == "" && kind == "unknown" {
		return nil
	}

	isProxy := asBool(risk["is_proxy"]) || asBool(risk["is_vpn"]) || asBool(risk["is_tor"])
	quality := "normal"
	switch kind {
	case "mobile":
		quality = "mobile"
	case "hosting":
		quality = "datacenter"
	default:
		if isProxy {
			quality = "proxy"
		}
	}

	return &IPCacheEntry{
		Owner:                 owner,
		ASN:                   asn,
		Location:              place,
		GeoCountryShort:       countryCode,
		IPType:                kind,
		IPTypeReason:          reason,
		IPTypeConfidence:      ClassificationConfidence(reason),
		Quality:               quality,
		IsProxy:               isProxy,
		IsMobile:              kind == "mobile",
		IsHosting:             kind == "hosting",
		IPTypeSources:         []string{source},
		ClassificationVersion: IPClassificationVersion,
		CachedAt:              float64(time.Now().Unix()),
	}
}

// LoadCache 线程安全地加载本地 IP 缓存文件
func (e *IPIntelEngine) LoadCache() map[string]IPCacheEntry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.loadCacheLocked()
}

func (e *IPIntelEngine) loadCacheLocked() map[string]IPCacheEntry {
	raw, err := os.ReadFile(e.cacheFile)
	if err != nil {
		return make(map[string]IPCacheEntry)
	}
	var cache map[string]IPCacheEntry
	if err := json.Unmarshal(raw, &cache); err != nil || cache == nil {
		return make(map[string]IPCacheEntry)
	}
	return cache
}

// SaveCache 原子写入并清理过期的本地 IP 缓存
func (e *IPIntelEngine) SaveCache(cache map[string]IPCacheEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.saveCacheLocked(cache)
}

func (e *IPIntelEngine) saveCacheLocked(cache map[string]IPCacheEntry) {
	dir := filepath.Dir(e.cacheFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	now := float64(time.Now().Unix())
	cleaned := make(map[string]IPCacheEntry, len(cache))
	for ip, entry := range cache {
		age := now - entry.CachedAt
		if age >= 0 && age < IPCacheTTLSeconds {
			cleaned[ip] = entry
		}
	}
	data, err := json.MarshalIndent(cleaned, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(e.cacheFile, data, 0o600)
}

func (e *IPIntelEngine) isStopping() bool {
	if e.stopCh == nil {
		return false
	}
	select {
	case <-e.stopCh:
		return true
	default:
		return false
	}
}

func (e *IPIntelEngine) fetchProviderJSON(ctx context.Context, req *http.Request, limit int64) (any, bool) {
	host := req.URL.Hostname()
	e.mu.RLock()
	cooldownUntil := e.cooldowns[host]
	e.mu.RUnlock()
	if e.isStopping() || time.Now().Before(cooldownUntil) {
		return nil, false
	}

	req = req.WithContext(ctx)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", fmt.Sprintf("3XUI-VPNGate-IP/%d", IPClassificationVersion))

	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.setCooldown(host, 30*time.Second)
		return nil, false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		delay := 5 * time.Minute
		if retry := strings.TrimSpace(resp.Header.Get("Retry-After")); retry != "" {
			if secs, err := strconv.Atoi(retry); err == nil && secs > 0 {
				delay = time.Duration(secs) * time.Second
			}
		}
		if delay < time.Minute {
			delay = time.Minute
		}
		if host == "api.ipapi.is" {
			// ipapi.is 匿名配额在 UTC 00:00 重置
			now := time.Now().UTC()
			nextReset := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
			if until := time.Until(nextReset); until > delay {
				delay = until
			}
		}
		e.setCooldown(host, delay)
		return nil, false
	}
	if resp.StatusCode == http.StatusForbidden {
		e.setCooldown(host, 24*time.Hour)
		return nil, false
	}
	if resp.StatusCode >= 500 {
		e.setCooldown(host, 30*time.Second)
		return nil, false
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, false
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, false
	}
	return decoded, true
}

func (e *IPIntelEngine) setCooldown(host string, d time.Duration) {
	if host == "" || d <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	target := time.Now().Add(d)
	if cur, ok := e.cooldowns[host]; !ok || target.After(cur) {
		e.cooldowns[host] = target
	}
}

// QueryASNCategory 通过 ipverse/as-ip-blocks 查询 ASN 分类（hosting / isp / unclassified）
func (e *IPIntelEngine) QueryASNCategory(ctx context.Context, asnVal string) string {
	m := reASNNumber.FindStringSubmatch(strings.TrimSpace(asnVal))
	if len(m) != 2 {
		return ""
	}
	num, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil || num == 0 {
		return ""
	}
	number := m[1]

	e.mu.RLock()
	if cached, ok := e.asnCache[number]; ok && time.Now().Before(cached.expiresAt) {
		e.mu.RUnlock()
		return cached.category
	}
	e.mu.RUnlock()

	targetURL := fmt.Sprintf("%s/%s/aggregated.json", strings.TrimRight(e.ipverseBase, "/"), number)
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return ""
	}
	data, ok := e.fetchProviderJSON(ctx, req, 512*1024)
	category := ""
	valid := false
	if ok {
		if mData := asMap(data); mData != nil && asString(mData["asn"]) == number {
			if meta := asMap(mData["metadata"]); meta != nil {
				valid = true
				category = asString(meta["category"])
				if category == "" {
					category = "unclassified"
				}
			}
		}
	}

	ttl := 5 * time.Minute
	if valid {
		ttl = time.Duration(IPCacheTTLSeconds) * time.Second
	}
	e.mu.Lock()
	if len(e.asnCache) >= 2048 {
		for k := range e.asnCache {
			delete(e.asnCache, k)
			break
		}
	}
	e.asnCache[number] = asnCacheItem{category: category, expiresAt: time.Now().Add(ttl)}
	e.mu.Unlock()
	return category
}

// QueryPublicIP 依次查询 ipquery.io 与 ipapi.is 获取公网 IP 报告
func (e *IPIntelEngine) QueryPublicIP(ctx context.Context, ip string) *IPCacheEntry {
	sources := []struct {
		name string
		url  string
	}{
		{"ipquery.io", fmt.Sprintf("%s/%s?format=json", strings.TrimRight(e.ipqueryBase, "/"), url.PathEscape(ip))},
		{"ipapi.is", fmt.Sprintf("%s/?q=%s", strings.TrimRight(e.ipapiBase, "/"), url.QueryEscape(ip))},
	}
	for _, src := range sources {
		req, err := http.NewRequest(http.MethodGet, src.url, nil)
		if err != nil {
			continue
		}
		data, ok := e.fetchProviderJSON(ctx, req, 64*1024)
		if !ok {
			continue
		}
		if entry := ParseIPReport(ip, asMap(data), src.name); entry != nil {
			return entry
		}
	}
	return nil
}

// LookupSingle 查询单个公网 IP（优先命中本地缓存，未命中则实时查询并写入缓存）
func (e *IPIntelEngine) LookupSingle(ctx context.Context, rawIP string) *IPCacheEntry {
	ip := PublicIP(rawIP)
	if ip == "" {
		return nil
	}
	nodes := []Node{{IP: ip}}
	e.EnrichNodes(ctx, nodes)
	cache := e.LoadCache()
	if entry, ok := cache[ip]; ok {
		cp := entry
		return &cp
	}
	return nil
}

// EnrichNodes 为节点列表批量补全 IP 归属、运营商、ASN 与网络类型（支持本地缓存与并发限速）
func (e *IPIntelEngine) EnrichNodes(ctx context.Context, nodes []Node) int {
	if len(nodes) == 0 {
		return 0
	}
	cache := e.LoadCache()
	now := float64(time.Now().Unix())

	ipsToQuery := make([]string, 0)
	queued := make(map[string]struct{})

	for i := range nodes {
		ip := PublicIP(firstNonEmpty(nodes[i].IP, nodes[i].RemoteHost))
		if ip == "" {
			continue
		}
		if entry, ok := cache[ip]; ok && entry.ClassificationVersion == IPClassificationVersion {
			ttl := float64(IPCacheTTLSeconds)
			if entry.RetryLookup {
				ttl = 300
			}
			if age := now - entry.CachedAt; age >= 0 && age < ttl {
				applyIPCacheEntry(&nodes[i], entry)
				continue
			}
		}
		if _, dup := queued[ip]; !dup {
			queued[ip] = struct{}{}
			ipsToQuery = append(ipsToQuery, ip)
		}
	}

	if len(ipsToQuery) == 0 {
		return 0
	}

	newEntries := make(map[string]IPCacheEntry)
	var mu sync.Mutex
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup

	for _, ip := range ipsToQuery {
		if e.isStopping() || ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(targetIP string) {
			defer wg.Done()
			defer func() { <-sem }()
			if e.isStopping() || ctx.Err() != nil {
				return
			}
			report := e.QueryPublicIP(ctx, targetIP)
			entry := IPCacheEntry{
				IPType:                "unknown",
				Quality:               "normal",
				IPTypeReason:          "provider_data_unverified",
				IPTypeConfidence:      "low",
				IPTypeSources:         []string{},
				ClassificationVersion: IPClassificationVersion,
				CachedAt:              now,
				RetryLookup:           true,
			}
			if report != nil {
				entry = *report
				entry.CachedAt = now
				entry.ClassificationVersion = IPClassificationVersion
				entry.RetryLookup = false
			}

			if entry.IPType == "unknown" && entry.ASN != "" {
				cat := e.QueryASNCategory(ctx, entry.ASN)
				if cat != "" {
					entry.IPTypeSources = append(entry.IPTypeSources, "ipverse/as-ip-blocks")
					switch cat {
					case "hosting":
						entry.IPType = "hosting"
						entry.IPTypeReason = "asn_hosting"
						entry.IPTypeConfidence = "medium"
						entry.IsHosting = true
						entry.Quality = "datacenter"
						entry.RetryLookup = false
					case "isp":
						entry.IPType = "residential"
						entry.IPTypeReason = "asn_isp"
						entry.IPTypeConfidence = "medium"
						entry.RetryLookup = false
					}
				} else {
					entry.RetryLookup = true
				}
			}

			if report == nil && entry.Owner == "" {
				if prior, ok := cache[targetIP]; ok && prior.Owner != "" && len(prior.IPTypeSources) > 0 {
					entry.Owner = prior.Owner
					entry.ASN = prior.ASN
					entry.ASName = prior.ASName
					entry.Location = prior.Location
					entry.GeoCountryShort = prior.GeoCountryShort
					entry.IPTypeSources = append([]string(nil), prior.IPTypeSources...)
					entry.IPTypeReason = "last_known_metadata"
				}
			}

			mu.Lock()
			newEntries[targetIP] = entry
			mu.Unlock()
		}(ip)
	}
	wg.Wait()

	if len(newEntries) == 0 {
		return 0
	}

	e.mu.Lock()
	merged := e.loadCacheLocked()
	for ip, entry := range newEntries {
		merged[ip] = entry
	}
	e.saveCacheLocked(merged)
	e.mu.Unlock()

	updated := 0
	for i := range nodes {
		ip := PublicIP(firstNonEmpty(nodes[i].IP, nodes[i].RemoteHost))
		if entry, ok := newEntries[ip]; ok {
			applyIPCacheEntry(&nodes[i], entry)
			updated++
		}
	}
	return updated
}

func applyIPCacheEntry(node *Node, entry IPCacheEntry) {
	node.Owner = entry.Owner
	node.ASN = entry.ASN
	node.ASName = entry.ASName
	node.Location = entry.Location
	node.GeoCountryShort = entry.GeoCountryShort
	node.IPType = entry.IPType
	node.Quality = entry.Quality
	node.IsProxy = entry.IsProxy
	node.IsHosting = entry.IsHosting
	node.IsMobile = entry.IsMobile
	node.IPTypeReason = entry.IPTypeReason
	node.IPTypeConfidence = entry.IPTypeConfidence
	if len(entry.IPTypeSources) > 0 {
		node.IPTypeSources = append([]string(nil), entry.IPTypeSources...)
	} else {
		node.IPTypeSources = []string{}
	}
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case json.Number:
		return t.String()
	default:
		return ""
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func uniqueNonEmpty(vals ...string) []string {
	seen := make(map[string]struct{}, len(vals))
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
