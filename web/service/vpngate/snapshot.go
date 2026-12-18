package vpngate

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

//go:embed mirror/vpngate.csv mirror/vpngate.meta.json
var embeddedMirrorFS embed.FS

const (
	// MaxSnapshotBytes 订阅快照最大字节数限制（12 MB）
	MaxSnapshotBytes = 12 * 1024 * 1024
	// MaxConfigBytes 单个 OpenVPN 配置文件最大字节数限制（128 KB）
	MaxConfigBytes = 128 * 1024
	// MaxConfigLineBytes 单行 OpenVPN 配置最大字节数限制
	MaxConfigLineBytes = 240
	// VPNGateSharedCASHA256 VPNGate 公共共享 CA 证书的 SHA-256 指纹
	VPNGateSharedCASHA256 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
	// VPNGateTLSName VPNGate 公共证书对应的 TLS 验证主机名
	VPNGateTLSName = "opengw.net"
)

var (
	// requiredColumns VPNGate CSV 订阅必须包含的列名
	requiredColumns = []string{
		"HostName",
		"IP",
		"Score",
		"Ping",
		"Speed",
		"CountryLong",
		"CountryShort",
		"NumVpnSessions",
		"OpenVPN_ConfigData_Base64",
	}

	// safeDirectives 允许保留的 OpenVPN 安全指令白名单，防止恶意配置执行外部脚本或危险选项
	safeDirectives = map[string]struct{}{
		"auth": {}, "cipher": {}, "client": {},
		"connect-retry": {}, "connect-retry-max": {}, "connect-timeout": {},
		"data-ciphers": {}, "data-ciphers-fallback": {},
		"dev": {}, "dev-type": {}, "dhcp-option": {},
		"explicit-exit-notify": {}, "keepalive": {}, "key-direction": {},
		"mute": {}, "nobind": {}, "persist-key": {}, "persist-tun": {},
		"ping": {}, "ping-restart": {}, "ping-timer-rem": {},
		"proto": {}, "pull": {}, "rcvbuf": {}, "remote": {},
		"remote-cert-tls": {}, "remote-random": {}, "remote-random-hostname": {},
		"reneg-sec": {}, "resolv-retry": {}, "route-delay": {},
		"sndbuf": {}, "tls-cipher": {}, "tls-ciphersuites": {},
		"tls-client": {}, "tls-version-min": {}, "verb": {},
		"verify-x509-name": {},
	}

	// safeInlineBlocks 允许的内联块类型
	safeInlineBlocks = map[string]map[string]struct{}{
		"ca":   {"CERTIFICATE": {}},
		"cert": {"CERTIFICATE": {}},
		"key": {
			"PRIVATE KEY":           {},
			"RSA PRIVATE KEY":       {},
			"EC PRIVATE KEY":        {},
			"ENCRYPTED PRIVATE KEY": {},
		},
		"tls-auth":  {"OpenVPN Static key V1": {}},
		"tls-crypt": {"OpenVPN Static key V1": {}},
	}

	// validProtocols 允许的 OpenVPN 传输协议
	validProtocols = map[string]struct{}{
		"udp": {}, "udp4": {}, "udp6": {},
		"tcp": {}, "tcp4": {}, "tcp6": {},
		"tcp-client": {}, "tcp4-client": {}, "tcp6-client": {},
	}

	reOptionToken   = regexp.MustCompile(`^[A-Za-z0-9_.,:%+=!@*-]+$`)
	reHostLabel     = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	reInlineBegin   = regexp.MustCompile(`^-----BEGIN (.+)-----$`)
	reBase64Line    = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
	rePortNumber    = regexp.MustCompile(`^[0-9]{1,5}$`)
	reTunDev        = regexp.MustCompile(`^tun[0-9]*$`)
	reControlChars  = regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x7f-\x{009f}\x{2028}\x{2029}]`)
	reWhitespaceSep = regexp.MustCompile(`[ \t]+`)
)

// CountryTranslations 常见国家英文全称到中文名称的映射表
var CountryTranslations = map[string]string{
	"Japan":                    "日本",
	"Korea Republic of":        "韩国",
	"Korea":                    "韩国",
	"Republic of Korea":        "韩国",
	"Thailand":                 "泰国",
	"United States":            "美国",
	"United Kingdom":           "英国",
	"Russian Federation":       "俄罗斯",
	"Russian":                  "俄罗斯",
	"Viet Nam":                 "越南",
	"Vietnam":                  "越南",
	"China":                    "中国",
	"Taiwan":                   "台湾",
	"Taiwan Province of China": "台湾",
	"Hong Kong":                "香港",
	"Singapore":                "新加坡",
	"Malaysia":                 "马来西亚",
	"Indonesia":                "印度尼西亚",
	"India":                    "印度",
	"Philippines":              "菲律宾",
	"Australia":                "澳大利亚",
	"New Zealand":              "新西兰",
	"Canada":                   "加拿大",
	"Ukraine":                  "乌克兰",
	"France":                   "法国",
	"Germany":                  "德国",
	"Netherlands":              "荷兰",
	"Sweden":                   "瑞典",
	"Norway":                   "挪威",
	"Spain":                    "西班牙",
	"Turkey":                   "土耳其",
	"South Africa":             "南非",
	"Brazil":                   "巴西",
	"Argentina":                "阿根廷",
	"Chile":                    "智利",
	"Mexico":                   "墨西哥",
	"Egypt":                    "埃及",
	"Romania":                  "罗马尼亚",
	"Poland":                   "波兰",
	"Kazakhstan":               "哈萨克斯坦",
	"Georgia":                  "格鲁吉亚",
	"Mongolia":                 "蒙古",
	"Saudi Arabia":             "沙特阿拉伯",
	"Iran":                     "伊朗",
	"Iraq":                     "伊拉克",
	"Colombia":                 "哥伦比亚",
	"Cambodia":                 "柬埔寨",
	"Ireland":                  "爱尔兰",
	"Italy":                    "意大利",
	"Switzerland":              "瑞士",
	"Belgium":                  "比利时",
	"Austria":                  "奥地利",
	"Denmark":                  "丹麦",
	"Finland":                  "芬兰",
	"Portugal":                 "葡萄牙",
	"Greece":                   "希腊",
	"Czech Republic":           "捷克",
	"Hungary":                  "匈牙利",
	"Israel":                   "以色列",
	"United Arab Emirates":     "阿联酋",
	"UAE":                      "阿联酋",
	"Macao":                    "澳门",
	"Macau":                    "澳门",
	"Iceland":                  "冰岛",
	"Luxembourg":               "卢森堡",
}

// TranslateCountry 将国家英文全称翻译为中文显示名
func TranslateCountry(countryLong string) string {
	trimmed := strings.TrimSpace(countryLong)
	if cn, ok := CountryTranslations[trimmed]; ok {
		return cn
	}
	return trimmed
}

// ValidRemoteHost 校验主机名或 IP 地址是否合法且安全（禁止 IPv6 Zone ID）
func ValidRemoteHost(host string) bool {
	if host == "" || strings.Contains(host, "%") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	name := strings.TrimSuffix(host, ".")
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !reHostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// DecodeConfig 严格解码 Base64 编码的 OpenVPN 配置文本
func DecodeConfig(encoded string) (string, error) {
	compact := strings.Join(strings.Fields(encoded), "")
	if compact == "" {
		return "", errors.New("OpenVPN 配置为空")
	}
	raw, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return "", fmt.Errorf("OpenVPN Base64 解码失败: %w", err)
	}
	if len(raw) == 0 || len(raw) > MaxConfigBytes {
		return "", errors.New("OpenVPN 配置大小超出安全限制")
	}
	// 严格验证 UTF-8 有效性
	if !utf8.Valid(raw) {
		return "", errors.New("OpenVPN 配置包含非法 UTF-8 字节")
	}
	return string(raw), nil
}

// validateInlineBlock 校验内联 PEM/密钥块并提取 CA 证书 DER 字节
func validateInlineBlock(tag string, lines []string) ([][]byte, error) {
	if len(lines) == 0 {
		return nil, fmt.Errorf("空的 OpenVPN <%s> 块", tag)
	}
	allowedLabels := safeInlineBlocks[tag]
	var certs [][]byte
	var currentLabel string
	var data []string

	for _, line := range lines {
		if currentLabel == "" {
			match := reInlineBegin.FindStringSubmatch(line)
			if len(match) != 2 {
				return nil, fmt.Errorf("无效的 OpenVPN <%s> 起始头", tag)
			}
			if _, ok := allowedLabels[match[1]]; !ok {
				return nil, fmt.Errorf("不支持的 OpenVPN <%s> 块类型: %s", tag, match[1])
			}
			currentLabel = match[1]
			continue
		}
		if line == fmt.Sprintf("-----END %s-----", currentLabel) {
			joined := strings.Join(data, "")
			if joined == "" {
				return nil, fmt.Errorf("OpenVPN <%s> 块内容为空", tag)
			}
			if tag == "tls-auth" || tag == "tls-crypt" {
				if _, err := hex.DecodeString(joined); err != nil {
					return nil, fmt.Errorf("无效的 OpenVPN <%s> 十六进制密钥: %w", tag, err)
				}
			} else {
				decoded, err := base64.StdEncoding.DecodeString(joined)
				if err != nil {
					return nil, fmt.Errorf("无效的 OpenVPN <%s> Base64 内容: %w", tag, err)
				}
				if tag == "ca" {
					certs = append(certs, decoded)
				}
			}
			currentLabel = ""
			data = data[:0]
			continue
		}
		if reBase64Line.MatchString(line) {
			data = append(data, line)
		} else {
			return nil, fmt.Errorf("OpenVPN <%s> 块包含非法字符", tag)
		}
	}
	if currentLabel != "" {
		return nil, fmt.Errorf("未闭合的 OpenVPN <%s> 块", tag)
	}
	return certs, nil
}

// ValidateOpenVPNConfig 校验并规范化 OpenVPN 配置，返回可安全传递给 openvpn 进程的文本
func ValidateOpenVPNConfig(configText string) (string, error) {
	if configText == "" || len(configText) > MaxConfigBytes {
		return "", errors.New("OpenVPN 配置大小无效")
	}
	configText = strings.ReplaceAll(configText, "\r\n", "\n")
	if reControlChars.MatchString(configText) {
		return "", errors.New("OpenVPN 配置包含非法控制字符")
	}

	var canonical []string
	directives := make(map[string]struct{})
	blocks := make(map[string]struct{})
	currentBlock := ""
	var blockData []string
	sharedCA := false

	for _, rawLine := range strings.Split(configText, "\n") {
		if len(rawLine) > MaxConfigLineBytes {
			return "", errors.New("OpenVPN 配置单行过长")
		}
		line := strings.Trim(rawLine, " \t")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if currentBlock != "" {
			if line == "</"+currentBlock+">" {
				certs, err := validateInlineBlock(currentBlock, blockData)
				if err != nil {
					return "", err
				}
				for _, cert := range certs {
					sum := sha256.Sum256(cert)
					if hex.EncodeToString(sum[:]) == VPNGateSharedCASHA256 {
						sharedCA = true
					}
				}
				canonical = append(canonical, "<"+currentBlock+">")
				canonical = append(canonical, blockData...)
				canonical = append(canonical, line)
				blocks[currentBlock] = struct{}{}
				currentBlock = ""
				blockData = nil
			} else {
				blockData = append(blockData, line)
			}
			continue
		}

		if strings.HasPrefix(line, "<") {
			if !strings.HasSuffix(line, ">") {
				return "", errors.New("无效的 OpenVPN 内联标签")
			}
			tag := line[1 : len(line)-1]
			if _, ok := safeInlineBlocks[tag]; !ok {
				return "", fmt.Errorf("不允许的 OpenVPN 内联块: %s", tag)
			}
			if _, dup := blocks[tag]; dup {
				return "", fmt.Errorf("重复的 OpenVPN 内联块: %s", tag)
			}
			currentBlock = tag
			continue
		}

		parts := reWhitespaceSep.Split(line, -1)
		directive := strings.TrimPrefix(parts[0], "--")
		args := parts[1:]
		if _, ok := safeDirectives[directive]; !ok {
			return "", fmt.Errorf("不安全的 OpenVPN 指令: %s", directive)
		}
		for _, arg := range args {
			if !reOptionToken.MatchString(arg) {
				return "", fmt.Errorf("OpenVPN 指令参数包含非法字符: %s", directive)
			}
		}

		switch directive {
		case "remote":
			if len(args) != 2 && len(args) != 3 {
				return "", errors.New("无效的 OpenVPN remote 指令参数个数")
			}
			if !ValidRemoteHost(args[0]) || !rePortNumber.MatchString(args[1]) {
				return "", errors.New("无效的 OpenVPN remote 地址或端口")
			}
			port, _ := strconv.Atoi(args[1])
			if port < 1 || port > 65535 {
				return "", errors.New("OpenVPN remote 端口超出范围")
			}
			if len(args) == 3 {
				if _, ok := validProtocols[args[2]]; !ok {
					return "", errors.New("无效的 OpenVPN remote 协议")
				}
			}
		case "dev":
			if len(args) != 1 || !reTunDev.MatchString(args[0]) {
				return "", errors.New("仅允许使用 TUN 类型设备")
			}
		case "dev-type":
			if len(args) != 1 || args[0] != "tun" {
				return "", errors.New("仅允许 dev-type tun")
			}
		case "proto":
			if len(args) != 1 {
				return "", errors.New("无效的 proto 指令")
			}
			if _, ok := validProtocols[args[0]]; !ok {
				return "", errors.New("不支持的 OpenVPN 协议")
			}
		case "auth", "cipher", "data-ciphers", "data-ciphers-fallback":
			if len(args) != 1 {
				return "", errors.New("无效的加密或认证算法指令")
			}
			for _, token := range strings.Split(strings.ToLower(args[0]), ":") {
				if token == "none" || token == "null" {
					return "", errors.New("禁止使用 none/null 空加密算法")
				}
			}
		}

		directives[directive] = struct{}{}
		if len(args) == 0 {
			canonical = append(canonical, directive)
		} else {
			canonical = append(canonical, directive+" "+strings.Join(args, " "))
		}
	}

	if currentBlock != "" {
		return "", errors.New("存在未闭合的 OpenVPN 内联块")
	}
	if _, ok := directives["client"]; !ok {
		return "", errors.New("缺少 client 指令")
	}
	if _, ok := directives["remote"]; !ok {
		return "", errors.New("缺少 remote 指令")
	}
	for _, reqBlock := range []string{"ca", "cert", "key"} {
		if _, ok := blocks[reqBlock]; !ok {
			return "", fmt.Errorf("缺少必需的 <%s> 证书块", reqBlock)
		}
	}

	if sharedCA {
		filtered := make([]string, 0, len(canonical)+1)
		for _, line := range canonical {
			first, _, _ := strings.Cut(line, " ")
			if first != "verify-x509-name" {
				filtered = append(filtered, line)
			}
		}
		filtered = append(filtered, fmt.Sprintf("verify-x509-name %s name", VPNGateTLSName))
		canonical = filtered
	}
	return strings.Join(canonical, "\n") + "\n", nil
}

// ParseAndValidateSnapshot 解析并安全校验 VPNGate CSV 快照文本
func ParseAndValidateSnapshot(text string, maxRows int) ([]map[string]string, error) {
	if len(text) == 0 || len(text) > MaxSnapshotBytes {
		return nil, errors.New("VPNGate 快照大小无效")
	}

	rawLines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return nil, errors.New("VPNGate 快照内容为空")
	}
	lines[0] = strings.TrimPrefix(lines[0], "#")

	reader := csv.NewReader(strings.NewReader(strings.Join(lines, "\n")))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true

	headers, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("读取 CSV 表头失败: %w", err)
	}
	headerSet := make(map[string]int, len(headers))
	for idx, h := range headers {
		headerSet[strings.TrimSpace(h)] = idx
	}
	for _, req := range requiredColumns {
		if _, ok := headerSet[req]; !ok {
			return nil, fmt.Errorf("VPNGate 快照缺少必需列: %s", req)
		}
	}

	rows := make([]map[string]string, 0, 128)
	for {
		rec, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			continue
		}
		normalized := make(map[string]string, len(headers))
		for idx, h := range headers {
			if idx < len(rec) {
				normalized[strings.TrimSpace(h)] = rec[idx]
			} else {
				normalized[strings.TrimSpace(h)] = ""
			}
		}
		ip := strings.TrimSpace(normalized["IP"])
		b64 := strings.TrimSpace(normalized["OpenVPN_ConfigData_Base64"])
		if !ValidRemoteHost(ip) || b64 == "" {
			continue
		}
		cfgText, err := DecodeConfig(b64)
		if err != nil {
			continue
		}
		canonicalCfg, err := ValidateOpenVPNConfig(cfgText)
		if err != nil {
			continue
		}
		normalized["_canonical_config"] = canonicalCfg
		rows = append(rows, normalized)
		if maxRows > 0 && len(rows) >= maxRows {
			break
		}
	}
	if len(rows) == 0 {
		return nil, errors.New("VPNGate 快照中不包含有效节点")
	}
	return rows, nil
}

// ParseRemote 从 OpenVPN 配置文本中提取远端地址、端口与传输协议
func ParseRemote(configText string, fallbackIP string) (string, int, string) {
	remoteHost := fallbackIP
	remotePort := 0
	proto := "unknown"
	for _, rawLine := range strings.Split(configText, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		cmd := strings.ToLower(parts[0])
		if cmd == "proto" && len(parts) >= 2 {
			proto = strings.ToLower(parts[1])
		} else if cmd == "remote" && len(parts) >= 3 {
			remoteHost = parts[1]
			if p, err := strconv.Atoi(parts[2]); err == nil {
				remotePort = p
			}
			if len(parts) >= 4 {
				proto = strings.ToLower(parts[3])
			}
		}
	}
	return remoteHost, remotePort, proto
}

// IsConfigTCP 判断 OpenVPN 配置是否使用 TCP 传输协议
func IsConfigTCP(configText string) bool {
	_, _, proto := ParseRemote(configText, "")
	return strings.Contains(strings.ToLower(proto), "tcp")
}

// ReadEmbeddedMirrorSnapshot 读取编译内置的离线快照文件，作为无网络/被墙时的兜底数据源
func ReadEmbeddedMirrorSnapshot() (string, string, error) {
	csvBytes, err := embeddedMirrorFS.ReadFile("mirror/vpngate.csv")
	if err != nil {
		return "", "", fmt.Errorf("读取内置快照失败: %w", err)
	}
	metaBytes, _ := embeddedMirrorFS.ReadFile("mirror/vpngate.meta.json")
	return string(csvBytes), string(metaBytes), nil
}

// ParseMirrorMetaFreshness 解析备用快照元数据，返回快照年龄（秒）与生成时间文本
func ParseMirrorMetaFreshness(metaJSON string) (float64, string) {
	if strings.TrimSpace(metaJSON) == "" {
		return 0, ""
	}
	var meta struct {
		GeneratedAtISO string `json:"generated_at_iso"`
	}
	if err := json.Unmarshal([]byte(metaJSON), &meta); err != nil || meta.GeneratedAtISO == "" {
		return 0, ""
	}
	ts, err := time.Parse(time.RFC3339, meta.GeneratedAtISO)
	if err != nil {
		return 0, meta.GeneratedAtISO
	}
	age := time.Since(ts).Seconds()
	if age < 0 {
		age = 0
	}
	return age, meta.GeneratedAtISO
}

// SafeFileName 将节点标识转换为安全的文件名
func SafeFileName(value string) string {
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "node"
	}
	return out
}
