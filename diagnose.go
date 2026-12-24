package main

import (
	"fmt"
	"net"
	"slices"
	"sync"
	"time"
)

// flowCount is the number of source ports tried. A fault on half of the
// load-balanced paths is missed once in 4096 runs.
const flowCount = 12

type report struct {
	Target     string    `json:"target"`
	IP         string    `json:"ip"`
	HelloBytes sizes     `json:"hello_bytes"`
	Cause      string    `json:"cause"`
	Flows      *flows    `json:"flows,omitempty"`
	Variants   *variants `json:"variants,omitempty"`
	Location   *location `json:"location"`
	Note       string    `json:"note,omitempty"`
	Hops       []hop     `json:"hops,omitempty"`
}
type sizes struct {
	Classic int `json:"classic"`
	Hybrid  int `json:"hybrid"`
}
type flows struct {
	Tested     int `json:"tested"`
	PQBlocked  int `json:"pq_blocked"`
	AllBlocked int `json:"all_blocked"`
}
type variants struct {
	Hybrid        outcome `json:"hybrid"`
	PaddedClassic outcome `json:"padded_classic"`
	SplitClassic  outcome `json:"split_classic"`
}
type location struct {
	Low      int    `json:"low"`
	High     int    `json:"high"`
	Evidence string `json:"evidence"`
	LastHop  bool   `json:"last_hop"`
}
type hop struct {
	TTL       int      `json:"ttl"`
	Addresses []string `json:"addresses"`
	Classic   outcome  `json:"classic,omitempty"`
	Hybrid    outcome  `json:"hybrid,omitempty"`
}

func diagnose(host string, port, maxHops int) (*report, error) {
	addr, err := net.ResolveIPAddr("ip4", host)
	if err != nil {
		return nil, err
	}
	classic, hybrid, padded, err := hellos(host)
	if err != nil {
		return nil, fmt.Errorf("building ClientHello: %w", err)
	}
	ports, err := freePorts(flowCount)
	if err != nil {
		return nil, err
	}
	rep := &report{
		Target:     net.JoinHostPort(host, fmt.Sprint(port)),
		IP:         addr.IP.String(),
		HelloBytes: sizes{len(classic), len(hybrid)},
	}
	p := &prober{ip: addr.IP, port: port}
	if !p.measureRTT(ports) {
		rep.Cause = "unreachable"
		return rep, nil
	}

	// full sends hello over the whole path until it gets through. A real block
	// fails every time, loss does not; three tries, or eight if the path loses
	// packets. An explicit answer beats silence, as ICMP errors are often rate
	// limited. sure means that it was seen twice.
	full := func(sport int, hello []byte, split int) (worst outcome, sure bool) {
		worst = silent
		seen := 0
		for try := 0; try < 3 || try < 8 && seen < 2 && p.lossy.Load(); try++ {
			r := p.send(sport, hello, 2*p.wait, 0, split)
			if r == ok {
				return ok, true
			}
			if r != silent && r != unmeasured {
				worst = r
				seen++
			}
		}
		return worst, seen >= 2
	}
	result := func(sport int, hello []byte, split int) outcome {
		r, _ := full(sport, hello, split)
		return r
	}

	// 1. Which paths fail, and is it really about post-quantum?
	type flow struct {
		hybrid, classic outcome
		sure            bool
	}
	results := make([]flow, flowCount)
	var wg sync.WaitGroup
	for i, sport := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].hybrid, results[i].sure = full(sport, hybrid, 0)
			if results[i].classic = ok; results[i].hybrid != ok {
				results[i].classic = result(sport, classic, 0)
			}
		}()
	}
	wg.Wait()
	rep.Flows = &flows{Tested: flowCount}
	var bad []int
	refuses := map[int]bool{}
	var how outcome
	for i, f := range results {
		if f.classic != ok {
			rep.Flows.AllBlocked++
		} else if f.hybrid != ok {
			if how == "" || how == silent {
				how = f.hybrid
			}
			bad = append(bad, ports[i])
			refuses[ports[i]] = f.sure && f.hybrid.blocked()
		}
	}
	rep.Flows.PQBlocked = len(bad)
	if bad == nil {
		rep.Cause = "none"
		if rep.Flows.AllBlocked == flowCount {
			rep.Cause = "unreachable"
		}
		return rep, nil
	}

	// 2. What exactly fails on such a path?
	v := &variants{how, result(bad[0], padded, 0), result(bad[0], classic, 100)}
	rep.Variants = v
	switch {
	case v.SplitClassic != ok:
		rep.Cause = "no-reassembly"
	case v.PaddedClassic != ok:
		rep.Cause = "size"
	default:
		rep.Cause = "mlkem"
	}
	if how == expired {
		// With a full TTL this is a firewall saying "administratively prohibited".
		// The socket API reports it exactly like a TTL expiry.
		rep.Note = lookalike
		return rep, nil
	}

	// 3. Where? Measure two failing paths, one after the other.
	var traces []trace
	for _, sport := range bad[:min(2, len(bad))] {
		t := locate(path{
			classic: func(ttl int) outcome { return p.send(sport, classic, p.wait, ttl, 0) },
			hybrid:  func(ttl int) outcome { return p.send(sport, hybrid, p.wait, ttl, 0) },
			pause:   icmpPause,
			refuses: refuses[sport],
		}, maxHops)
		traces = append(traces, t)
		mute := true
		for _, r := range t.classic {
			mute = mute && r != expired
		}
		if t.place == nil && mute {
			break // the routers are mute: a second path will not help
		}
	}
	icmpPause()
	rep.Hops = p.hops(traces[0])
	where, note := combine(traces)
	rep.Note = note
	if where != nil {
		rep.Location = &location{where.low, where.high, where.evidence, where.high == where.dist}
	}
	if result(bad[0], classic, 0) != ok {
		rep.Location, rep.Note = nil, "classic TLS stopped working during the test: rate limited?"
	}
	return rep, nil
}

// measureRTT sets the round-trip time and the time to wait for an answer. It
// returns false if the server cannot be reached. Losing a packet adds a second to
// a connect, so it goes on until one connect is faster than that: too long a wait
// lets the server time out, which looks like a refusal.
func (p *prober) measureRTT(ports []int) bool {
	for i, sport := range ports {
		if i >= 3 && p.rtt < 900*time.Millisecond { // also if none succeeded
			break
		}
		start := time.Now()
		if c, err := p.connect(sport, connectTries, connectTimeout); err == nil {
			if rtt := time.Since(start); p.rtt == 0 || rtt < p.rtt {
				p.rtt = rtt
			}
			hangUp(c)
		}
	}
	p.wait = min(3*time.Second, max(600*time.Millisecond, 5*p.rtt))
	return p.rtt > 0
}

// hops describes the path. Several UDP flows reveal the routers sharing a
// load-balanced hop.
func (p *prober) hops(t trace) []hop {
	list := make([]hop, t.dist)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range list {
		ttl := i + 1
		list[i] = hop{TTL: ttl, Addresses: []string{}, Classic: t.classic[ttl], Hybrid: t.hybrid[ttl]}
		if ttl == t.dist && t.classic[ttl] == ok {
			list[i].Addresses = []string{p.ip.String()}
			continue
		}
		for flow := range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				a := hopAddress(p.ip, ttl, flow, p.wait)
				mu.Lock()
				defer mu.Unlock()
				if a != "" && !slices.Contains(list[i].Addresses, a) {
					list[i].Addresses = append(list[i].Addresses, a)
				}
			}()
		}
	}
	wg.Wait()
	for i := range list {
		slices.Sort(list[i].Addresses)
	}
	return list
}
