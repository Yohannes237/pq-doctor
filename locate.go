package main

import (
	"fmt"
	"time"
)

// place says that the blocking device is hop low, hop high, or something
// invisible between them. low 0 is this machine.
type place struct {
	low, high int
	evidence  string // "refusal" or "silence"
	dist      int    // hops to the server
}

type trace struct {
	place           *place
	why             string // why place is nil
	dist            int
	classic, hybrid map[int]outcome
}

// path sends one of the two hellos with a given TTL, always along the same path.
type path struct {
	classic, hybrid func(ttl int) outcome
	pause           func() // outlasts the usual limit of one ICMP message per second
}

const (
	lookalike = "the device refuses with an ICMP error that looks like an expired packet"
	tooLossy  = "too much packet loss to conclude"
)

func icmpPause() { time.Sleep(1100 * time.Millisecond) }

// locate walks one path.
//
// An ICMP expiry or a repeated reset is proof. Silence is not: it can be packet
// loss or ICMP rate limiting. It counts only if, twice, the same router answers
// for the classic hello right after staying silent for the hybrid one.
func locate(p path, maxHops int) trace {
	t := trace{classic: map[int]outcome{}, hybrid: map[int]outcome{}}
	expiries := false
	for t.dist = 1; t.dist <= maxHops; t.dist++ {
		r := p.classic(t.dist)
		if r == silent || r == unmeasured {
			p.pause()
			r = p.classic(t.dist)
		}
		t.classic[t.dist] = r
		expiries = expiries || r == expired
		if r == ok || r.blocked() {
			break
		}
	}
	if t.classic[t.dist] != ok {
		t.dist = min(t.dist, maxHops)
		t.why = "server further than -max-hops, or the path changed"
		return t
	}
	// the answer may have been lost at the true distance
	for t.dist > 1 && t.classic[t.dist-1] == silent && (p.classic(t.dist-1) == ok || p.classic(t.dist-1) == ok) {
		t.dist--
		t.classic[t.dist] = ok
	}

	blocks := func(ttl int) bool { // a blocking device refuses every time
		n := 0
		for range 3 {
			if p.hybrid(ttl).blocked() {
				n++
			}
		}
		return n >= 2
	}
	// settle measures hop h until the answer can be trusted. It returns silent
	// only with proof, and unmeasured if there is too much loss.
	settle := func(h int) outcome {
		r := p.hybrid(h)
		if r.blocked() && !blocks(h) {
			r = p.hybrid(h)
		}
		if (r != silent && r != unmeasured) || t.classic[h] != expired {
			return r
		}
		for try, good := 0, 0; try < 6; try++ {
			p.pause()
			if r = p.hybrid(h); r == unmeasured {
				continue
			} else if r != silent {
				return r
			}
			if p.classic(h) == expired {
				if good++; good == 2 {
					return silent
				}
			}
		}
		return unmeasured
	}
	// silence concludes that the hybrid hello vanishes before hop h. One expiry
	// report may be a stray, so the last hop reached must confirm.
	silence := func(h int) trace {
		for a := h - 1; a > 0; a-- {
			if t.hybrid[a] != expired {
				continue
			}
			p.pause()
			r := p.hybrid(a)
			if r != expired {
				r = settle(a)
			}
			switch t.hybrid[a] = r; r {
			case expired:
				t.place = &place{a, h, "silence", t.dist}
				return t
			case silent:
				h = a
			default:
				t.why = tooLossy
				return t
			}
		}
		t.place = &place{0, h, "silence", t.dist}
		return t
	}
	alive := 0 // furthest hop that seems to have received the hybrid hello
	for h := 1; h <= t.dist; h++ {
		r := settle(h)
		if t.classic[h] == expired {
			switch r {
			case silent:
				t.hybrid[h] = silent
				return silence(h)
			case unmeasured:
				t.why = tooLossy
				return t
			}
		}
		t.hybrid[h] = r
		switch {
		case r == expired && h == t.dist:
			// nothing can expire on the server: a firewall is refusing with
			// an ICMP error that the socket API does not tell apart
			t.why = lookalike
			return t
		case r == expired:
			alive = h
		case r.blocked():
			for h-1 > alive && blocks(h-1) {
				h--
				t.hybrid[h] = r
			}
			t.place = &place{h - 1, h, "refusal", t.dist}
			return t
		case r == ok:
			t.why = "the failure is not reproducible"
			return t
		}
	}
	if !expiries {
		t.why = "silent drop, and no router reported an expired packet"
		return t
	}
	return silence(t.dist)
}

// combine cross-checks the traces of several failing paths.
func combine(traces []trace) (*place, string) {
	var best *place
	why := ""
	for _, t := range traces {
		p := t.place
		switch {
		case p == nil:
			if why == "" {
				why = t.why
			}
		case best == nil || *p == *best:
			best = p
		case p.dist == best.dist && p.low >= best.low && p.high <= best.high:
			best = p // same place, narrower
		case p.dist == best.dist && p.low <= best.low && p.high >= best.high:
		default:
			return nil, fmt.Sprintf("two failing paths are blocked at different places: hops %d-%d and hops %d-%d",
				best.low, best.high, p.low, p.high)
		}
	}
	if best != nil {
		return best, ""
	}
	return nil, why
}
