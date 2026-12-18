package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/logger"
	"github.com/mhsanaei/3x-ui/v3/web/service"
	"github.com/mhsanaei/3x-ui/v3/web/service/vpngate"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"
)

func TestVPNGateControllerRoutesEndToEnd(t *testing.T) {
	logger.InitLogger(logging.WARNING)
	gin.SetMode(gin.TestMode)
	t.Setenv("VPNGATE_DATA_DIR", t.TempDir())

	mgr := service.GetVPNGateManager()
	mgr.SetProbeFunc(func(ctx context.Context, node vpngate.Node) (int, error) {
		return 33, nil
	})
	// 启动前设为临时空闲端口，避免与宿主机端口冲突
	cfg := mgr.GetConfig()
	cfg.ProxyPort = 0
	if err := mgr.Start(); err != nil {
		t.Fatalf("启动 VPNGate Manager 失败: %v", err)
	}
	defer func() {
		_ = os.RemoveAll(t.TempDir())
		mgr.Stop()
	}()

	router := gin.New()
	NewVPNGateController(router.Group("/panel/api/vpngate"))

	// 1. 测试 GET /gateway-status
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/panel/api/vpngate/gateway-status", nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gateway-status 状态码异常: %d body=%s", rec.Code, rec.Body.String())
	}
	var statusResp struct {
		Success bool                        `json:"success"`
		Obj     vpngate.GatewayStatusReport `json:"obj"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil || !statusResp.Success || len(statusResp.Obj.Services) < 5 {
		t.Fatalf("gateway-status 响应格式异常: err=%v body=%s", err, rec.Body.String())
	}

	// 2. 测试 GET /logs
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/panel/api/vpngate/logs", nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"logs"`) {
		t.Fatalf("logs 接口异常: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 获取一个内置节点 ID 用于后续接口验证
	nodes := mgr.GetNodes(false)
	if len(nodes) == 0 {
		t.Fatalf("期望已载入内置离线节点")
	}
	sampleID := nodes[0].ID

	// 3. 测试 GET /config/:id 下载 .ovpn 文件
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/panel/api/vpngate/config/"+sampleID, nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "client") {
		t.Fatalf("下载 .ovpn 配置异常: code=%d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/x-openvpn-profile") {
		t.Fatalf("下载 Content-Type 不符: %s", ct)
	}

	// 4. 测试 POST /favorite 收藏节点
	favBody, _ := json.Marshal(map[string]string{"id": sampleID})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/vpngate/favorite", bytes.NewReader(favBody))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), sampleID) {
		t.Fatalf("favorite 接口异常: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. 测试 POST /test-node 单节点测速
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/vpngate/test-node", bytes.NewReader(favBody))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"available"`) {
		t.Fatalf("test-node 接口异常: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 6. 测试 POST /connect 连接节点 + POST /disconnect 断开
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/vpngate/connect", bytes.NewReader(favBody))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"success":true`) {
		t.Fatalf("connect 接口异常: code=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/vpngate/disconnect", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"success":true`) {
		t.Fatalf("disconnect 接口异常: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 7. 测试 POST /test-nodes 边界拦截（空列表）
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/vpngate/test-nodes", bytes.NewReader([]byte(`{"ids":[]}`)))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"success":false`) {
		t.Fatalf("空列表批量测速应当返回 success=false: body=%s", rec.Body.String())
	}
}
