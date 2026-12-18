//go:build !linux

package vpngate

import "runtime"

// PlatformSupported 在非 Linux 平台返回不支持完整 TUN 策略路由的提示，但不阻碍管理面板、节点拉取、代理网关框架及单元测试运行
func PlatformSupported() (bool, string) {
	return false, "当前运行平台为 " + runtime.GOOS + "，完整 OpenVPN + TUN 策略路由网关需在启用 /dev/net/tun 的 Linux VPS 或 Docker 容器中运行"
}

// SetupPolicyRouting 在非 Linux 平台为空操作
func SetupPolicyRouting(iface string, table int, priority int) error {
	return nil
}

// CleanupPolicyRouting 在非 Linux 平台为空操作
func CleanupPolicyRouting(iface string, table int, priority int) {}

// TunInterfaceExists 在非 Linux 平台始终返回 false
func TunInterfaceExists(iface string) bool {
	return false
}

// DetectPhysicalInterface 在非 Linux 平台返回空
func DetectPhysicalInterface() string {
	return ""
}
