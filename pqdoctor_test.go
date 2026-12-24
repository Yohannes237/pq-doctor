package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

var mlkemShare = []byte{0x11, 0xec, 0x04, 0xc0} // group, then key length 1216

func TestHellos(t *testing.T) {
	classic, hybrid, padded, err := hellos("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(hybrid, mlkemShare) || bytes.Contains(classic, mlkemShare) || bytes.Contains(padded, mlkemShare) {
		t.Error("the ML-KEM key share must be in the hybrid hello only")
	}
	if len(hybrid) < hybridSize || len(padded) != len(hybrid) {
		t.Errorf("sizes: hybrid %d, padded %d", len(hybrid), len(padded))
	}
	if again, err := pad(padded, len(padded)+50); err != nil || len(again) != len(padded)+50 {
		t.Errorf("padding a padded hello: %d bytes, %v", len(again), err)
	}
	if _, err := pad(hybrid, 500); err == nil {
		t.Error("shrinking must fail")
	}
	for n := range classic {
		pad(classic[:n], 2000) // must not panic
	}
}

// Every hello must be valid for a real TLS server, or its rejection means nothing.
func TestServerAcceptsHellos(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	rep, err := diagnose("127.0.0.1", l.Addr().(*net.TCPAddr).Port, 5)
	if err != nil || rep.Cause != "none" {
		t.Fatalf("clean server: %+v, %v", rep, err)
	}
	classic, _, padded, _ := hellos("example.com")
	ports, _ := freePorts(1)
	p := &prober{ip: net.IPv4(127, 0, 0, 1), port: l.Addr().(*net.TCPAddr).Port}
	for name, r := range map[string]outcome{
		"padded": p.send(ports[0], padded, time.Second, 0, 0),
		"split":  p.send(ports[0], classic, time.Second, 0, 100),
	} {
		if r != ok {
			t.Errorf("%s: %s", name, r)
		}
	}
}

// fakeNet is a path of dist hops with a device at hop dev. A device that
// inspects before its TTL check also catches packets that would expire on it.
type fakeNet struct {
	dist, dev int
	early     bool
	answer    outcome // reset or silent
	mute      func(hop int) bool
	loss      float64 // probes that get no answer
	stray     float64 // expiry reports that are not about the hello
}

func (f fakeNet) path() path {
	send := func(ttl int, hybrid bool) outcome {
		if mrand.Float64() < f.loss {
			return silent
		}
		reached := ttl > f.dev || ttl == f.dev && f.early
		switch {
		case hybrid && reached && mrand.Float64() < f.stray:
			return expired
		case hybrid && reached:
			return f.answer
		case ttl >= f.dist:
			return ok
		case f.mute != nil && f.mute(ttl):
			return silent
		}
		return expired
	}
	return path{
		classic: func(ttl int) outcome { return send(ttl, false) },
		hybrid:  func(ttl int) outcome { return send(ttl, true) },
		pause:   func() {},
		refuses: f.answer.blocked(),
	}
}

func TestLocate(t *testing.T) {
	odd := func(h int) bool { return h%2 == 1 }
	all := func(int) bool { return true }
	for dist := 2; dist <= 12; dist++ {
		for dev := 1; dev < dist; dev++ {
			for _, early := range []bool{false, true} {
				for _, answer := range []outcome{reset, silent, refused} {
					for name, mute := range map[string]func(int) bool{"none": nil, "odd": odd, "all": all} {
						f := fakeNet{dist: dist, dev: dev, early: early, answer: answer, mute: mute}
						got := locate(f.path(), 20)
						if answer == silent && (name == "all" || dist == 2 && name == "odd") {
							if got.place != nil {
								t.Errorf("%+v: guessed %+v without evidence", f, *got.place)
							}
							continue
						}
						if got.place == nil {
							t.Errorf("%+v mute=%s: not located: %s", f, name, got.why)
						} else if p := *got.place; dev < p.low || dev > p.high || p.dist != dist {
							t.Errorf("%+v mute=%s: wrong place %+v", f, name, p)
						} else if (answer != silent || name == "none") && p.high-p.low != 1 {
							t.Errorf("%+v mute=%s: too wide %+v", f, name, p)
						}
					}
				}
			}
		}
	}
}

func TestLocateICMPLookalike(t *testing.T) {
	for dev := 1; dev < 6; dev++ {
		f := fakeNet{dist: 6, dev: dev, answer: expired}
		if got := locate(f.path(), 12); got.place != nil || got.why != lookalike {
			t.Errorf("device %d: %+v %s", dev, got.place, got.why)
		}
	}
}

func TestLocateUnderLoss(t *testing.T) {
	const runs = 20000
	for _, answer := range []outcome{reset, silent} {
		for _, loss := range []float64{0, 0.05, 0.2} {
			wrong, unknown := 0, 0
			for i := range runs {
				f := fakeNet{dist: 6, dev: 1 + i%5, answer: answer, loss: loss, stray: 0.03}
				p := locate(f.path(), 12).place
				if p == nil {
					unknown++
				} else if f.dev < p.low || f.dev > p.high {
					wrong++
				}
			}
			t.Logf("%s, %2.0f%% lost, 3%% stray: %.2f%% wrong, %.2f%% unknown", answer, 100*loss,
				100*float64(wrong)/runs, 100*float64(unknown)/runs)
			if wrong > runs/200 || unknown > runs/20 {
				t.Errorf("%s at %.0f%% loss: %d wrong, %d unknown out of %d", answer, 100*loss, wrong, unknown, runs)
			}
		}
	}
}

func TestCombine(t *testing.T) {
	a := trace{place: &place{3, 4, "refusal", 6}}
	wide := trace{place: &place{2, 5, "silence", 6}}
	far := trace{place: &place{0, 1, "refusal", 6}}
	none := trace{why: "x"}
	for _, c := range []struct {
		in   []trace
		want *place
	}{{[]trace{a, a}, a.place}, {[]trace{a, wide}, a.place}, {[]trace{wide, a}, a.place},
		{[]trace{none, a}, a.place}, {[]trace{a, far}, nil}, {[]trace{none}, nil}} {
		got, why := combine(c.in)
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want || got == nil && why == "" {
			t.Errorf("combine(%+v) = %+v, %q", c.in, got, why)
		}
	}
}

func TestRenderLocation(t *testing.T) {
	for _, c := range []struct {
		low, high int
		want      string
	}{{0, 1, "this machine or hop 1"}, {3, 4, "hop 3 or hop 4"}, {2, 6, "from hop 2 to hop 6"}} {
		var b strings.Builder
		render(&b, &report{Cause: "size", Location: &location{Low: c.low, High: c.high}})
		if !strings.Contains(b.String(), c.want) {
			t.Errorf("%d-%d: %s", c.low, c.high, b.String())
		}
	}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"a.example": "a.example 443", "a.example:8443": "a.example 8443",
		"https://a.example": "", "::1": "", "a:0": "", "a:x": "", ":443": "",
	} {
		h, p, err := parseTarget(in)
		if got := h + " " + big.NewInt(int64(p)).String(); (want == "") != (err != nil) || err == nil && got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
}

// Opt-in, needs the network: PQ_DOCTOR_TEST_HOST=example.com go test -run TTL
func TestTTLOnRealPath(t *testing.T) {
	host := os.Getenv("PQ_DOCTOR_TEST_HOST")
	if host == "" {
		t.Skip("PQ_DOCTOR_TEST_HOST not set")
	}
	addr, err := net.ResolveIPAddr("ip4", host)
	if err != nil {
		t.Fatal(err)
	}
	_, hybrid, _, err := hellos(host)
	if err != nil {
		t.Fatal(err)
	}
	ports, _ := freePorts(1)
	p := &prober{ip: addr.IP, port: 443}
	if !p.measureRTT(ports) {
		t.Fatal("unreachable")
	}
	dist := 0
	for ttl := 1; ttl <= 30 && dist == 0; ttl++ {
		switch r := p.send(ports[0], hybrid, p.wait, ttl, 0); {
		case r == ok:
			dist = ttl
		case r.blocked():
			t.Fatalf("ttl %d: %s", ttl, r)
		}
	}
	if dist < 2 {
		t.Fatalf("the TTL has no effect: answer at ttl %d", dist)
	}
	t.Logf("%s answers the hybrid hello from ttl %d on", host, dist)
}
