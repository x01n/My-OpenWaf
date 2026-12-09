//go:build !linux

package netcfg

import "syscall"

/**
 * ListenerControl 返回 net.ListenConfig.Control 回调。
 *
 * 非 Linux 平台没有统一的 setsockopt 工具链（x/sys/unix 在部分平台缺
 * TCP_CONGESTION 常量），本实现返回 nil，即完全沿用 Go 运行时默认行为。
 *
 * @param cfg TCP 调优参数（非 Linux 忽略）。
 * @return 恒为 nil。
 */
func ListenerControl(cfg TCPConfig) func(network, address string, c syscall.RawConn) error {
	return nil
}

/**
 * DialerControl 返回 net.Dialer.Control 回调。
 *
 * @param cfg TCP 调优参数（非 Linux 忽略）。
 * @return 恒为 nil。
 */
func DialerControl(cfg TCPConfig) func(network, address string, c syscall.RawConn) error {
	return nil
}
