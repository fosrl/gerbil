//go:build linux

package relay

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// limitUnsent keeps the kernel from buffering more than n bytes it can't send
// yet, so that packets queue up where they can be dropped.
func limitUnsent(conn syscall.Conn, n int) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, n)
	})
}
