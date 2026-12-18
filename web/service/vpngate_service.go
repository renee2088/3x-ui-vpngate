package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/config"
	"github.com/mhsanaei/3x-ui/v3/logger"
	"github.com/mhsanaei/3x-ui/v3/web/service/vpngate"
)

var (
	vpngateManagerOnce sync.Once
	vpngateManagerInst *vpngate.Manager
)

// GetVPNGateManager 获取全局唯一的 VPNGate 网关管理器实例
func GetVPNGateManager() *vpngate.Manager {
	vpngateManagerOnce.Do(func() {
		dataDir := strings.TrimSpace(os.Getenv("VPNGATE_DATA_DIR"))
		if dataDir == "" {
			dataDir = filepath.Join(config.GetDBFolderPath(), "vpngate")
		}
		vpngateManagerInst = vpngate.NewManager(dataDir)
	})
	return vpngateManagerInst
}

// StartVPNGate 启动全局 VPNGate 网关与后台维护协程（幂等调用）
func StartVPNGate() {
	if err := GetVPNGateManager().Start(); err != nil {
		logger.Warning("启动 VPNGate 网关失败:", err)
	}
}

// StopVPNGate 停止全局 VPNGate 网关并清理 OpenVPN 与策略路由
func StopVPNGate() {
	if vpngateManagerInst != nil {
		vpngateManagerInst.Stop()
	}
}

// VPNGateService 桥接 VPNGate 网关与 3x-ui 的设置、入站标签及 Xray 出站配置
type VPNGateService struct {
	SettingService     SettingService
	InboundService     InboundService
	XraySettingService XraySettingService
	XrayService        XrayService
}

// VPNGateOverviewResponse 返回前端所需的完整快照、Xray 联动状态与可用入站标签
type VPNGateOverviewResponse struct {
	vpngate.NodesSnapshot
	XraySync    vpngate.XraySyncStatus `json:"xray_sync"`
	InboundTags []string               `json:"inbound_tags"`
}

// GetOverview 获取 VPNGate 完整运行视图及 Xray 出站联动状态
func (s *VPNGateService) GetOverview() (*VPNGateOverviewResponse, error) {
	mgr := GetVPNGateManager()
	snap := mgr.GetSnapshot()

	xraySync := vpngate.XraySyncStatus{
		Tag:         snap.Config.XrayOutboundTag,
		InboundTags: []string{},
	}
	if tpl, err := s.SettingService.GetXrayConfigTemplate(); err == nil && tpl != "" {
		tpl = UnwrapXrayTemplateConfig(tpl)
		xraySync = vpngate.InspectVPNGateOutboundInTemplate(tpl, snap.Config)
	}

	inboundTags := []string{}
	if rawTags, err := s.InboundService.GetInboundTags(); err == nil && rawTags != "" {
		var parsed []string
		if json.Unmarshal([]byte(rawTags), &parsed) == nil {
			for _, t := range parsed {
				if t != "" && t != "api" {
					inboundTags = append(inboundTags, t)
				}
			}
		}
	}

	return &VPNGateOverviewResponse{
		NodesSnapshot: snap,
		XraySync:      xraySync,
		InboundTags:   inboundTags,
	}, nil
}

// UpdateConfig 校验端口不与 3x-ui 面板/订阅冲突后更新 VPNGate 配置
func (s *VPNGateService) UpdateConfig(next vpngate.Config) (string, error) {
	if webPort, err := s.SettingService.GetPort(); err == nil && webPort == next.ProxyPort {
		return "", fmt.Errorf("本地代理端口 %d 不能与 3x-ui 面板监听端口相同", next.ProxyPort)
	}
	if subPort, err := s.SettingService.GetSubPort(); err == nil && subPort == next.ProxyPort {
		return "", fmt.Errorf("本地代理端口 %d 不能与订阅服务监听端口相同", next.ProxyPort)
	}
	return GetVPNGateManager().UpdateConfig(next)
}

// SyncXrayOutbound 一键将本地 VPNGate 代理网关写入 Xray Outbounds 并配置分流规则，随后触发 Xray 热重启
func (s *VPNGateService) SyncXrayOutbound(req vpngate.XraySyncRequest) (*vpngate.XraySyncStatus, error) {
	mgr := GetVPNGateManager()
	cfg := mgr.GetConfig()

	tpl, err := s.SettingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, fmt.Errorf("读取 Xray 配置模板失败: %w", err)
	}
	tpl = UnwrapXrayTemplateConfig(tpl)

	updated, err := vpngate.ApplyVPNGateOutboundToTemplate(tpl, cfg, req)
	if err != nil {
		return nil, err
	}

	// SaveXraySetting 内部会自动执行 CheckXrayConfig 并调用 EnsureStatsRouting 保护 api 统计规则
	if err := s.XraySettingService.SaveXraySetting(updated); err != nil {
		return nil, fmt.Errorf("保存 Xray 配置模板失败: %w", err)
	}

	// 若用户更换了自定义 tag，同步持久化到 VPNGate 配置
	if tag := strings.TrimSpace(req.Tag); tag != "" && tag != cfg.XrayOutboundTag {
		cfg.XrayOutboundTag = tag
		_, _ = mgr.UpdateConfig(cfg)
	}

	s.XrayService.SetToNeedRestart()
	go func() {
		if restartErr := s.XrayService.RestartXray(true); restartErr != nil {
			logger.Warning("VPNGate 同步出站后重载 Xray 失败:", restartErr)
		}
	}()
	status := vpngate.InspectVPNGateOutboundInTemplate(updated, mgr.GetConfig())
	return &status, nil
}

// RemoveXrayOutbound 一键移除 Xray 配置中由 VPNGate 注入的出站与对应路由规则，并标记 Xray 重启
func (s *VPNGateService) RemoveXrayOutbound(tag string) (*vpngate.XraySyncStatus, error) {
	mgr := GetVPNGateManager()
	cfg := mgr.GetConfig()
	if strings.TrimSpace(tag) == "" {
		tag = cfg.XrayOutboundTag
	}

	tpl, err := s.SettingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, fmt.Errorf("读取 Xray 配置模板失败: %w", err)
	}
	tpl = UnwrapXrayTemplateConfig(tpl)

	updated, err := vpngate.RemoveVPNGateOutboundFromTemplate(tpl, tag)
	if err != nil {
		return nil, err
	}
	if err := s.XraySettingService.SaveXraySetting(updated); err != nil {
		return nil, fmt.Errorf("保存 Xray 配置模板失败: %w", err)
	}

	s.XrayService.SetToNeedRestart()
	go func() {
		if restartErr := s.XrayService.RestartXray(true); restartErr != nil {
			logger.Warning("VPNGate 移除出站后重载 Xray 失败:", restartErr)
		}
	}()
	status := vpngate.InspectVPNGateOutboundInTemplate(updated, cfg)
	return &status, nil
}
