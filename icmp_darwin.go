package main

import (
	"net"
	"syscall"
	"time"
)

// macOS does not report ICMP errors to unprivileged TCP sockets, so resets can
// be located but silent drops cannot.
func enableICMPErrors(syscall.RawConn) {}

func hopAddress(net.IP, int, int, time.Duration) string { return "" }
