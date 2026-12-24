//go:build linux || darwin

package main

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

type outcome string

const (
	ok         outcome = "ok"      // the server answered with a handshake message
	reset      outcome = "reset"   // connection reset or closed
	alert      outcome = "alert"   // TLS alert
	refused    outcome = "refused" // an ICMP error that cannot be a TTL expiry
	expired    outcome = "expired" // a router reported that the first segment expired
	silent     outcome = "silent"  // nothing came back
	unmeasured outcome = ""        // no usable connection
)

// blocked reports whether r proves that something actively refused the hello.
func (r outcome) blocked() bool { return r == reset || r == alert || r == refused }

type prober struct {
	ip   net.IP
	port int
	rtt  time.Duration // of a TCP connect
	wait time.Duration // for an answer

	lossy atomic.Bool // a TCP handshake was slow or failed: the path loses packets
}

const (
	connectTries   = 3
	connectTimeout = 4 * time.Second
)

// connect opens TCP from a fixed source port, so that load balancers keep
// sending it down the same path.
func (p *prober) connect(sport, tries int, timeout time.Duration) (*net.TCPConn, error) {
	d := net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{Port: sport},
		Control: func(_, _ string, c syscall.RawConn) error {
			return setopt(c, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		},
	}
	addr := net.TCPAddr{IP: p.ip, Port: p.port}
	var err error
	for range tries { // the SYN or its answer may get lost
		var c net.Conn
		if c, err = d.Dial("tcp4", addr.String()); err == nil {
			return c.(*net.TCPConn), nil
		}
		if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EADDRINUSE) {
			time.Sleep(time.Second) // still held by the previous connection
		}
	}
	return nil, err
}

// hangUp closes with a reset: it frees the port at once and leaves no session
// on the server.
func hangUp(c *net.TCPConn) {
	c.SetLinger(0)
	c.Close()
}

// send delivers hello from sport and reports what came back. ttl 0 keeps the
// system default. split 0 cuts at the segment size.
//
// The first segment goes out alone, so that an expiry notice is about it and
// not about the small second segment.
func (p *prober) send(sport int, hello []byte, wait time.Duration, ttl, split int) outcome {
	tries, timeout := connectTries, connectTimeout
	if ttl > 0 {
		// If the TCP handshake loses a packet, a late duplicate makes us send a
		// bare ACK once the TTL is lowered. Its expiry would pass for that of the
		// ClientHello. So give up before the one second retransmission timer.
		tries, timeout = 12, p.rtt+700*time.Millisecond
	}
	start := time.Now()
	c, err := p.connect(sport, tries, timeout)
	if err != nil || time.Since(start) > p.rtt+700*time.Millisecond {
		p.lossy.Store(true)
	}
	if err != nil {
		return unmeasured
	}
	defer hangUp(c)
	raw, err := c.SyscallConn()
	if err != nil {
		return unmeasured
	}
	enableICMPErrors(raw)
	if ttl > 0 {
		normal, err := getopt(raw, syscall.IPPROTO_IP, syscall.IP_TTL)
		if err != nil || setopt(raw, syscall.IPPROTO_IP, syscall.IP_TTL, ttl) != nil {
			return unmeasured
		}
		// the final reset must reach the server
		defer setopt(raw, syscall.IPPROTO_IP, syscall.IP_TTL, normal)
	}
	cut := split
	if cut == 0 {
		if cut, err = getopt(raw, syscall.IPPROTO_TCP, syscall.TCP_MAXSEG); err != nil || cut <= 0 {
			cut = 1400
		}
	}
	first, rest := hello, []byte(nil)
	if cut < len(hello) {
		first, rest = hello[:cut], hello[cut:]
	}
	firstWait := wait
	if rest != nil {
		firstWait = 50 * time.Millisecond
		if ttl > 0 {
			firstWait = wait / 2
		}
	}
	r, timedOut := exchange(c, first, firstWait)
	if timedOut && rest != nil {
		r, timedOut = exchange(c, rest, wait)
		if r == expired && ttl > 0 {
			return silent // only the second segment is known to have expired
		}
	}
	if timedOut {
		return silent
	}
	return r
}

// exchange writes b and classifies the first byte or error that comes back.
func exchange(c *net.TCPConn, b []byte, wait time.Duration) (r outcome, timedOut bool) {
	c.SetDeadline(time.Now().Add(wait))
	var buf [1]byte
	_, err := c.Write(b)
	if err == nil {
		_, err = io.ReadFull(c, buf[:])
	}
	switch {
	case err == nil && buf[0] == 0x16:
		return ok, false
	case err == nil && buf[0] == 0x15:
		return alert, false
	case err == nil, errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return reset, false
	case errors.Is(err, os.ErrDeadlineExceeded):
		return silent, true
	case errors.Is(err, syscall.EHOSTUNREACH):
		// TTL expiry, but also "administratively prohibited": see locatable
		return expired, false
	default:
		return refused, false
	}
}

// freePorts returns n source ports that were unused a moment ago.
func freePorts(n int) ([]int, error) {
	var ports []int
	for range n {
		l, err := net.ListenTCP("tcp4", nil)
		if err != nil {
			return nil, err
		}
		defer l.Close()
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	return ports, nil
}

func setopt(c syscall.RawConn, level, opt, v int) error {
	var err error
	if e := c.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), level, opt, v) }); e != nil {
		return e
	}
	return err
}

func getopt(c syscall.RawConn, level, opt int) (v int, err error) {
	if e := c.Control(func(fd uintptr) { v, err = syscall.GetsockoptInt(int(fd), level, opt) }); e != nil {
		return 0, e
	}
	return v, err
}
