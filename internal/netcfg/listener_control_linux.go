//go:build linux

package netcfg

import (
	"syscall"

	"golang.org/x/sys/unix"
	"log/slog"
)

// 包级日志入口；测试可通过 setLogger 替换以静音。
var netcfgLogger = slog.Default()

// setLogger 替换包级日志器（测试用；nil 时使用 slog.Default）。
func setLogger(l *slog.Logger) {
	if l == nil {
		netcfgLogger = slog.Default()
		return
	}
	netcfgLogger = l
}

// setTCPCongestion 对 fd 设置 TCP 拥塞控制算法；声明为变量以便测试注入失败
// 模拟「内核不支持 BBR」的降级路径。
var setTCPCongestion = func(fd int, algo string) error {
	return unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, algo)
}

/**
 * ListenerControl 返回 net.ListenConfig.Control 回调，在监听 socket 创建后、
 * accept 开始前设置 TCP 调优选项（TCP_NODELAY / TCP_CONGESTION / SO_KEEPALIVE）。
 *
 * setsockopt 失败（如内核不支持所选拥塞算法）只记录警告并继续，返回 nil：
 * 网络调优尽力而为，绝不能因调优失败阻塞监听建立（BBR 降级为系统默认）。
 *
 * @param cfg TCP 调优参数。
 * @return Control 回调；UDP 等其他网络上的 TCP 选项自然失败并被忽略。
 */
func ListenerControl(cfg TCPConfig) func(network, address string, c syscall.RawConn) error {
	return socketControl(cfg)
}

/**
 * DialerControl 返回 net.Dialer.Control 回调，在上游拨号 socket 上设置
 * 与监听侧相同的 TCP 调优选项。
 *
 * @param cfg TCP 调优参数。
 * @return Control 回调。
 */
func DialerControl(cfg TCPConfig) func(network, address string, c syscall.RawConn) error {
	return socketControl(cfg)
}

/**
 * socketControl 是 Linux 平台的公共实现：通过 RawConn.Control 在 socket
 * 创建时机同步设置套接字选项。
 *
 * @param cfg TCP 调优参数。
 */
func socketControl(cfg TCPConfig) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil
		}
		return c.Control(func(fd uintptr) {
			applySocketOptions(int(fd), cfg)
		})
	}
}

/**
 * applySocketOptions 对单个 TCP fd 依次应用 TCP_NODELAY、SO_KEEPALIVE 与
 * TCP_CONGESTION。任何一项失败只记警告，不中断后续选项。
 *
 * @param fd  已创建的 socket fd。
 * @param cfg TCP 调优参数。
 */
func applySocketOptions(fd int, cfg TCPConfig) {
	if cfg.NoDelay {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1); err != nil {
			netcfgLogger.Warn("netcfg: TCP_NODELAY failed", "fd", fd, "err", err)
		}
	}
	if cfg.KeepAlive {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1); err != nil {
			netcfgLogger.Warn("netcfg: SO_KEEPALIVE failed", "fd", fd, "err", err)
		}
	}
	algo := NormalizeTCPCongestion(cfg.Congestion)
	if algo != "" {
		if err := setTCPCongestion(fd, algo); err != nil {
			// BBR 依赖内核支持（>= 4.9 且编译进 BBR）；失败即降级系统默认。
			netcfgLogger.Warn("netcfg: TCP_CONGESTION failed, falling back to system default",
				"fd", fd, "algo", algo, "err", err)
		}
	}
}
