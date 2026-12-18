package vpngate

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// XraySyncStatus 描述当前 Xray 模板配置与本地 VPNGate 代理网关的联动状态
type XraySyncStatus struct {
	Synced       bool     `json:"synced"`
	Tag          string   `json:"tag"`
	Protocol     string   `json:"protocol"`
	Address      string   `json:"address"`
	Port         int      `json:"port"`
	AuthSynced   bool     `json:"auth_synced"`
	InSync       bool     `json:"in_sync"`
	RouteAll     bool     `json:"route_all"`
	InboundTags  []string `json:"inbound_tags"`
	MatchedRules int      `json:"matched_rules"`
}

// XraySyncRequest 描述一键同步 VPNGate 到 Xray 出站与分流规则的请求参数
type XraySyncRequest struct {
	Tag         string   `json:"tag"`
	Protocol    string   `json:"protocol"`     // socks / http，默认 socks
	InboundTags []string `json:"inbound_tags"` // 可选：指定哪些入站标签走 VPNGate 出站
	RouteAll    bool     `json:"route_all"`    // 是否将所有非私有/非 API 代理流量默认走 VPNGate 出站
}

// InspectVPNGateOutboundInTemplate 检查 Xray 模板配置中 VPNGate 出站与路由规则的当前同步状态
func InspectVPNGateOutboundInTemplate(templateJSON string, cfg Config) XraySyncStatus {
	tag := strings.TrimSpace(cfg.XrayOutboundTag)
	if tag == "" {
		tag = DefaultXrayOutboundTag
	}
	expectedAddr := localConnectHost(cfg.ProxyHost)
	expectedPort := cfg.ProxyPort
	expectedHasAuth := cfg.ProxyUser != "" && cfg.ProxyPass != ""

	status := XraySyncStatus{
		Tag:         tag,
		InboundTags: []string{},
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(templateJSON), &doc); err != nil || doc == nil {
		return status
	}

	// 检查 outbounds 中是否已存在目标标签
	if rawOutbounds, ok := doc["outbounds"].([]any); ok {
		for _, item := range rawOutbounds {
			ob, ok := item.(map[string]any)
			if !ok || asString(ob["tag"]) != tag {
				continue
			}
			status.Synced = true
			status.Protocol = strings.ToLower(asString(ob["protocol"]))
			if settings, ok := ob["settings"].(map[string]any); ok {
				if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
					if srv, ok := servers[0].(map[string]any); ok {
						status.Address = asString(srv["address"])
						if p, ok := srv["port"].(float64); ok {
							status.Port = int(p)
						}
						users, _ := srv["users"].([]any)
						hasAuth := len(users) > 0
						if !expectedHasAuth {
							status.AuthSynced = !hasAuth
						} else if hasAuth {
							if u0, ok := users[0].(map[string]any); ok {
								status.AuthSynced = asString(u0["user"]) == cfg.ProxyUser && asString(u0["pass"]) == cfg.ProxyPass
							}
						}
					}
				}
			}
			status.InSync = status.Synced && status.Address == expectedAddr && status.Port == expectedPort && status.AuthSynced
			break
		}
	}

	// 检查 routing.rules 中指向该 outboundTag 的分流规则
	if routing, ok := doc["routing"].(map[string]any); ok {
		if rules, ok := routing["rules"].([]any); ok {
			inboundSet := make(map[string]struct{})
			for _, item := range rules {
				rule, ok := item.(map[string]any)
				if !ok || asString(rule["outboundTag"]) != tag {
					continue
				}
				status.MatchedRules++
				if inTags, ok := rule["inboundTag"].([]any); ok {
					for _, t := range inTags {
						s := asString(t)
						if s != "" {
							inboundSet[s] = struct{}{}
						}
					}
				} else if asString(rule["network"]) == "tcp,udp" {
					status.RouteAll = true
				}
			}
			for t := range inboundSet {
				status.InboundTags = append(status.InboundTags, t)
			}
			slices.Sort(status.InboundTags)
		}
	}

	return status
}

// ApplyVPNGateOutboundToTemplate 将本地 VPNGate 代理网关写入/更新到 Xray 模板 JSON 中，
// 并按需更新路由分流规则，同时确保 api -> api 统计规则不受影响。
func ApplyVPNGateOutboundToTemplate(templateJSON string, cfg Config, req XraySyncRequest) (string, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(templateJSON), &doc); err != nil || doc == nil {
		return "", fmt.Errorf("解析 Xray 配置模板失败: %w", err)
	}

	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		tag = strings.TrimSpace(cfg.XrayOutboundTag)
	}
	if tag == "" {
		tag = DefaultXrayOutboundTag
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = "socks"
	}
	if proto != "socks" && proto != "http" {
		return "", errors.New("Xray 出站协议仅支持 socks 或 http")
	}

	serverObj := map[string]any{
		"address": localConnectHost(cfg.ProxyHost),
		"port":    cfg.ProxyPort,
	}
	if cfg.ProxyUser != "" && cfg.ProxyPass != "" {
		serverObj["users"] = []any{
			map[string]any{
				"user": cfg.ProxyUser,
				"pass": cfg.ProxyPass,
			},
		}
	}

	outboundObj := map[string]any{
		"tag":      tag,
		"protocol": proto,
		"settings": map[string]any{
			"servers": []any{serverObj},
		},
	}

	var outbounds []any
	if existing, ok := doc["outbounds"].([]any); ok {
		outbounds = existing
	}
	replaced := false
	for i, item := range outbounds {
		if ob, ok := item.(map[string]any); ok && asString(ob["tag"]) == tag {
			outbounds[i] = outboundObj
			replaced = true
			break
		}
	}
	if !replaced {
		outbounds = append(outbounds, outboundObj)
	}
	doc["outbounds"] = outbounds

	// 更新路由规则：先移除之前由此标签生成的自动规则，再按当前请求重新插入
	routing, ok := doc["routing"].(map[string]any)
	if !ok || routing == nil {
		routing = map[string]any{"domainStrategy": "AsIs", "rules": []any{}}
	}
	existingRules, _ := routing["rules"].([]any)
	filteredRules := make([]any, 0, len(existingRules)+1)
	for _, item := range existingRules {
		rule, ok := item.(map[string]any)
		if ok && asString(rule["outboundTag"]) == tag {
			// 仅清理自动管理的入站绑定规则或全局兜底规则，保留用户手写的精细域名/IP 规则
			_, hasDomain := rule["domain"]
			_, hasIP := rule["ip"]
			if !hasDomain && !hasIP {
				continue
			}
		}
		filteredRules = append(filteredRules, item)
	}

	cleanInbounds := make([]string, 0, len(req.InboundTags))
	for _, t := range req.InboundTags {
		t = strings.TrimSpace(t)
		if t != "" && t != "api" && !slices.Contains(cleanInbounds, t) {
			cleanInbounds = append(cleanInbounds, t)
		}
	}

	if len(cleanInbounds) > 0 {
		inTagsAny := make([]any, len(cleanInbounds))
		for i, t := range cleanInbounds {
			inTagsAny[i] = t
		}
		filteredRules = append(filteredRules, map[string]any{
			"type":        "field",
			"inboundTag":  inTagsAny,
			"outboundTag": tag,
		})
	} else if req.RouteAll {
		// 仅在末尾追加全流量兜底规则，确保前面的 api -> api、私网拦截等规则优先生效
		filteredRules = append(filteredRules, map[string]any{
			"type":        "field",
			"network":     "tcp,udp",
			"outboundTag": tag,
		})
	}

	routing["rules"] = filteredRules
	doc["routing"] = routing

	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("序列化 Xray 配置模板失败: %w", err)
	}
	return string(outBytes), nil
}

// RemoveVPNGateOutboundFromTemplate 从 Xray 模板 JSON 中移除 VPNGate 出站及所有指向它的路由规则
func RemoveVPNGateOutboundFromTemplate(templateJSON string, tag string) (string, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(templateJSON), &doc); err != nil || doc == nil {
		return "", fmt.Errorf("解析 Xray 配置模板失败: %w", err)
	}
	tag = strings.TrimSpace(tag)
	if tag == "" {
		tag = DefaultXrayOutboundTag
	}

	if existing, ok := doc["outbounds"].([]any); ok {
		kept := make([]any, 0, len(existing))
		for _, item := range existing {
			if ob, ok := item.(map[string]any); ok && asString(ob["tag"]) == tag {
				continue
			}
			kept = append(kept, item)
		}
		doc["outbounds"] = kept
	}

	if routing, ok := doc["routing"].(map[string]any); ok && routing != nil {
		if existingRules, ok := routing["rules"].([]any); ok {
			keptRules := make([]any, 0, len(existingRules))
			for _, item := range existingRules {
				if rule, ok := item.(map[string]any); ok && asString(rule["outboundTag"]) == tag {
					continue
				}
				keptRules = append(keptRules, item)
			}
			routing["rules"] = keptRules
			doc["routing"] = routing
		}
	}

	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("序列化 Xray 配置模板失败: %w", err)
	}
	return string(outBytes), nil
}

func localConnectHost(bindHost string) string {
	switch strings.TrimSpace(bindHost) {
	case "", "0.0.0.0":
		return "127.0.0.1"
	case "::":
		return "::1"
	default:
		return strings.TrimSpace(bindHost)
	}
}
