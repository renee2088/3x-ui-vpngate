//go:build !linux

package vpngate

import "syscall"

// bindSocketToDevice 在非 Linux 平台不执行 SO_BINDTODEVICE（仅保证跨平台编译及本地测试）
func bindSocketToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	return nil
}
