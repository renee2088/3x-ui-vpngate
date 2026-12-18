//go:build linux

package vpngate

import (
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindSocketToDevice 返回可用于 net.Dialer.Control 的套接字控制函数，将连接强制绑定到指定虚拟网卡（如 tun0）
func bindSocketToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		if sockErr != nil {
			if errors.Is(sockErr, unix.EPERM) {
				return fmt.Errorf("[错误代码 3006] [ERR_PROXY_BIND_TUN_PERM_DENIED] 绑定虚拟网卡 %s 失败，权限不足（需要 root 或 CAP_NET_RAW）: %w", iface, sockErr)
			}
			if errors.Is(sockErr, unix.ENODEV) {
				return fmt.Errorf("[错误代码 3004] [ERR_ROUTE_DEV_NOT_FOUND] 绑定虚拟网卡 %s 失败，设备不存在（OpenVPN 隧道未建立）: %w", iface, sockErr)
			}
			return sockErr
		}
		return nil
	}
}
