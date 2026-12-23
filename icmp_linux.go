package main

import (
	"net"
	"syscall"
	"time"
)

// enableICMPErrors makes the kernel report ICMP errors on an unprivileged socket.
func enableICMPErrors(c syscall.RawConn) {
	setopt(c, syscall.IPPROTO_IP, syscall.IP_RECVERR, 1)
}

// hopAddress returns the router that reports the expiry of a UDP datagram.
func hopAddress(ip net.IP, ttl, flow int, wait time.Duration) string {
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 33434 + flow})
	if err != nil {
		return ""
	}
	defer c.Close()
	raw, err := c.SyscallConn()
	if err != nil {
		return ""
	}
	enableICMPErrors(raw)
	if setopt(raw, syscall.IPPROTO_IP, syscall.IP_TTL, ttl) != nil {
		return ""
	}
	c.Write([]byte("pq-doctor"))
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		var oob [512]byte
		n := 0
		raw.Control(func(fd uintptr) {
			_, n, _, _, err = syscall.Recvmsg(int(fd), make([]byte, 256), oob[:],
				syscall.MSG_ERRQUEUE|syscall.MSG_DONTWAIT)
		})
		if err != nil {
			continue
		}
		msgs, _ := syscall.ParseSocketControlMessage(oob[:n])
		for _, m := range msgs {
			// struct sock_extended_err (16 bytes), then the sender's sockaddr_in
			const originICMP, timeExceeded = 2, 11
			if m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_RECVERR &&
				len(m.Data) >= 24 && m.Data[4] == originICMP && m.Data[5] == timeExceeded {
				return net.IP(m.Data[20:24]).String()
			}
		}
	}
	return ""
}
