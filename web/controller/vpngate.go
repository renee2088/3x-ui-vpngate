package controller

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/web/service"
	"github.com/mhsanaei/3x-ui/v3/web/service/vpngate"

	"github.com/gin-gonic/gin"
)

// VPNGateController 提供 VPNGate 节点管理、本地代理网关控制、自检日志及 Xray 出站联动 API
type VPNGateController struct {
	vpngateService service.VPNGateService
}

// NewVPNGateController 创建并注册 VPNGate 路由组
func NewVPNGateController(g *gin.RouterGroup) *VPNGateController {
	a := &VPNGateController{}
	a.initRouter(g)
	return a
}

func (a *VPNGateController) initRouter(g *gin.RouterGroup) {
	g.GET("/snapshot", a.getSnapshot)
	g.GET("/gateway-status", a.getGatewayStatus)
	g.GET("/logs", a.getLogs)
	g.GET("/config/:id", a.downloadConfig)

	g.POST("/settings", a.updateSettings)
	g.POST("/refresh", a.refreshNodes)
	g.POST("/connect", a.connectNode)
	g.POST("/disconnect", a.disconnect)
	g.POST("/favorite", a.toggleFavorite)
	g.POST("/test-node", a.testNode)
	g.POST("/test-nodes", a.testMultipleNodes)
	g.POST("/test-proxy", a.testProxy)
	g.POST("/xray/sync", a.syncXrayOutbound)
	g.POST("/xray/remove", a.removeXrayOutbound)
}

func (a *VPNGateController) getSnapshot(c *gin.Context) {
	overview, err := a.vpngateService.GetOverview()
	jsonObj(c, overview, err)
}

func (a *VPNGateController) getGatewayStatus(c *gin.Context) {
	report := service.GetVPNGateManager().GatewayStatus()
	jsonObj(c, report, nil)
}

func (a *VPNGateController) getLogs(c *gin.Context) {
	logs := service.GetVPNGateManager().GetLogs()
	jsonObj(c, gin.H{"logs": logs}, nil)
}

func (a *VPNGateController) downloadConfig(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	fname, content, err := service.GetVPNGateManager().GetNodeConfig(nodeID)
	if err != nil {
		jsonMsg(c, "下载 OpenVPN 配置失败", err)
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fname))
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/x-openvpn-profile", []byte(content))
}

func (a *VPNGateController) updateSettings(c *gin.Context) {
	var cfg vpngate.Config
	if err := c.ShouldBindJSON(&cfg); err != nil {
		jsonMsg(c, "请求参数解析失败", err)
		return
	}
	msg, err := a.vpngateService.UpdateConfig(cfg)
	if err != nil {
		jsonMsg(c, msg, err)
		return
	}
	jsonObj(c, gin.H{"message": msg, "config": service.GetVPNGateManager().GetConfig()}, nil)
}

func (a *VPNGateController) refreshNodes(c *gin.Context) {
	var payload struct {
		DiscoveryCountries *[]string `json:"discovery_countries"`
	}
	_ = c.ShouldBindJSON(&payload)
	updateCountries := payload.DiscoveryCountries != nil
	var countries []string
	if payload.DiscoveryCountries != nil {
		countries = *payload.DiscoveryCountries
	}
	msg, running, saved := service.GetVPNGateManager().RefreshNodes(countries, updateCountries)
	jsonObj(c, gin.H{
		"message":             msg,
		"running":             running,
		"discovery_countries": saved,
	}, nil)
}

func (a *VPNGateController) connectNode(c *gin.Context) {
	var payload struct {
		ID string `json:"id"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		jsonMsg(c, "请求参数解析失败", err)
		return
	}
	msg, err := service.GetVPNGateManager().ConnectNode(payload.ID, false)
	if err != nil {
		jsonMsg(c, "连接节点失败", err)
		return
	}
	jsonObj(c, gin.H{"message": msg}, nil)
}

func (a *VPNGateController) disconnect(c *gin.Context) {
	err := service.GetVPNGateManager().Disconnect()
	jsonMsg(c, "已断开 VPNGate 连接", err)
}

func (a *VPNGateController) toggleFavorite(c *gin.Context) {
	var payload struct {
		ID string `json:"id"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		jsonMsg(c, "请求参数解析失败", err)
		return
	}
	favs, msg, err := service.GetVPNGateManager().ToggleFavorite(payload.ID)
	if err != nil {
		jsonMsg(c, "更新收藏失败", err)
		return
	}
	jsonObj(c, gin.H{"favorite_node_ids": favs, "message": msg}, nil)
}

func (a *VPNGateController) testNode(c *gin.Context) {
	var payload struct {
		ID string `json:"id"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		jsonMsg(c, "请求参数解析失败", err)
		return
	}
	node, err := service.GetVPNGateManager().TestNode(payload.ID)
	if err != nil {
		jsonMsg(c, "节点测速失败", err)
		return
	}
	jsonObj(c, gin.H{"node": node}, nil)
}

func (a *VPNGateController) testMultipleNodes(c *gin.Context) {
	var payload struct {
		IDs []string `json:"ids"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		jsonMsg(c, "请求参数解析失败", err)
		return
	}
	if len(payload.IDs) == 0 {
		jsonMsg(c, "请至少选择一个待测节点", fmt.Errorf("节点列表为空"))
		return
	}
	if len(payload.IDs) > vpngate.DefaultManualTestLimit {
		jsonMsg(c, "超出批量测速限制", fmt.Errorf("单次最多批量测试 %d 个节点", vpngate.DefaultManualTestLimit))
		return
	}
	// 批量测速采用异步执行避免触碰 HTTP WriteTimeout，前端通过轮询 snapshot 实时观察探测进度
	idsCopy := append([]string(nil), payload.IDs...)
	go func() {
		_, _ = service.GetVPNGateManager().TestMultipleNodes(idsCopy)
	}()
	jsonObj(c, gin.H{
		"started": true,
		"count":   len(idsCopy),
		"message": fmt.Sprintf("已在后台启动 %d 个节点的并发复测", len(idsCopy)),
	}, nil)
}

func (a *VPNGateController) testProxy(c *gin.Context) {
	res := service.GetVPNGateManager().CheckProxyHealth()
	jsonObj(c, res, nil)
}

func (a *VPNGateController) syncXrayOutbound(c *gin.Context) {
	var req vpngate.XraySyncRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, "请求参数解析失败", err)
		return
	}
	status, err := a.vpngateService.SyncXrayOutbound(req)
	if err != nil {
		jsonMsg(c, "同步 Xray 出站失败", err)
		return
	}
	jsonObj(c, gin.H{
		"message":   "已将 VPNGate 本地代理网关同步至 Xray 出站并触发重载",
		"xray_sync": status,
	}, nil)
}

func (a *VPNGateController) removeXrayOutbound(c *gin.Context) {
	var payload struct {
		Tag string `json:"tag"`
	}
	_ = c.ShouldBindJSON(&payload)
	status, err := a.vpngateService.RemoveXrayOutbound(payload.Tag)
	if err != nil {
		jsonMsg(c, "移除 Xray 出站失败", err)
		return
	}
	jsonObj(c, gin.H{
		"message":   "已从 Xray 配置中移除 VPNGate 出站及对应分流规则",
		"xray_sync": status,
	}, nil)
}
