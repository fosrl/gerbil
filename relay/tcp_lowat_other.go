//go:build !linux

package relay

import "syscall"

func limitUnsent(syscall.Conn, int) {}
