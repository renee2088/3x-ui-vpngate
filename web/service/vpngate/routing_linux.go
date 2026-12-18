//go:build linux

package vpngate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const policyRouteProtocol = "static"

var policyRoutingMu sync.Mutex

// PlatformSupported 指示当前操作系统支持完整的 OpenVPN + Linux 策略路由网关功能
func PlatformSupported() (bool, string) {
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return false, "未检测到 /dev/net/tun 设备，请加载 tun 内核模块或在容器中挂载 --device /dev/net/tun"
	}
	if _, err := exec.LookPath("openvpn"); err != nil {
		return false, "未检测到 openvpn 可执行文件，请安装 openvpn 软件包"
	}
	return true, ""
}

// SetupPolicyRouting 为指定虚拟网卡配置独立策略路由表，避免劫持宿主机默认路由与 SSH/Xray 入站流量
func SetupPolicyRouting(iface string, table int, priority int) error {
	policyRoutingMu.Lock()
	defer policyRoutingMu.Unlock()

	if iface == "" {
		iface = DefaultTunInterface
	}
	if table <= 0 {
		table = DefaultRouteTable
	}
	if priority <= 0 {
		priority = DefaultRoutePriority
	}

	cleanupPolicyRoutingLocked(iface, table, priority)

	tableStr := strconv.Itoa(table)
	prioStr := strconv.Itoa(priority)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	routeArgs := []string{"-4", "route", "add", "default", "dev", iface, "table", tableStr, "proto", policyRouteProtocol}
	if out, err := exec.CommandContext(ctx, "ip", routeArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("[ERR_ROUTE_TABLE_ADD_FAILED] 添加策略路由表失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	ruleArgs := []string{"-4", "rule", "add", "pref", prioStr, "oif", iface, "table", tableStr, "protocol", policyRouteProtocol}
	if out, err := exec.CommandContext(ctx, "ip", ruleArgs...).CombinedOutput(); err != nil {
		cleanupPolicyRoutingLocked(iface, table, priority)
		return fmt.Errorf("[ERR_ROUTE_TABLE_ADD_FAILED] 添加策略路由规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 放宽虚拟网卡的反向路径过滤，避免非对称策略路由回包被内核静默丢弃
	_ = exec.CommandContext(ctx, "sysctl", "-w", fmt.Sprintf("net.ipv4.conf.%s.rp_filter=2", iface)).Run()
	return nil
}

// CleanupPolicyRouting 清理指定虚拟网卡的策略路由规则与路由表项
func CleanupPolicyRouting(iface string, table int, priority int) {
	policyRoutingMu.Lock()
	defer policyRoutingMu.Unlock()
	cleanupPolicyRoutingLocked(iface, table, priority)
}

func cleanupPolicyRoutingLocked(iface string, table int, priority int) {
	if iface == "" {
		iface = DefaultTunInterface
	}
	if table <= 0 {
		table = DefaultRouteTable
	}
	if priority <= 0 {
		priority = DefaultRoutePriority
	}
	tableStr := strconv.Itoa(table)
	prioStr := strconv.Itoa(priority)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "ip", "-4", "rule", "del", "pref", prioStr, "oif", iface, "table", tableStr, "protocol", policyRouteProtocol).Run()
	_ = exec.CommandContext(ctx, "ip", "-4", "route", "del", "default", "dev", iface, "table", tableStr, "proto", policyRouteProtocol).Run()
}

// TunInterfaceExists 检查指定的 TUN 网卡当前是否已由内核创建
func TunInterfaceExists(iface string) bool {
	if iface == "" {
		iface = DefaultTunInterface
	}
	_, err := os.Stat("/sys/class/net/" + iface)
	return err == nil
}

// DetectPhysicalInterface 自动探测宿主机默认物理出口网卡，用于绕开 VPN 隧道直测节点原始延迟
func DetectPhysicalInterface() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "route").Output()
	if err != nil {
		return ""
	}
	bestDev := ""
	bestMetric := 1<<31 - 1
	fallbackDev := ""
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "default") {
			continue
		}
		parts := strings.Fields(line)
		dev := ""
		metric := 0
		for i := 0; i < len(parts)-1; i++ {
			if parts[i] == "dev" {
				dev = parts[i+1]
			} else if parts[i] == "metric" {
				if m, err := strconv.Atoi(parts[i+1]); err == nil {
					metric = m
				}
			}
		}
		if dev == "" {
			continue
		}
		if fallbackDev == "" {
			fallbackDev = dev
		}
		if strings.HasPrefix(dev, "tun") || strings.HasPrefix(dev, "tap") || strings.HasPrefix(dev, "wg") || strings.HasPrefix(dev, "ppp") {
			continue
		}
		if metric < bestMetric {
			bestMetric = metric
			bestDev = dev
		}
	}
	if bestDev != "" {
		return bestDev
	}
	return fallbackDev
}
