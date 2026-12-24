package main

import (
	"fmt"
	"math"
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
	refuses         bool   // with a full TTL, the hybrid hello gets a refusal
}

const (
	lookalike = "the device refuses with an ICMP error that looks like an expired packet"
	tooLossy  = "too much packet loss to conclude"
)

func icmpPause() { time.Sleep(1100 * time.Millisecond) }

// locate walks one path.
//
// An ICMP expiry or a refusal is evidence, and must repeat as either can be a
// stray. Silence is weaker: it can be packet loss or ICMP rate limiting. It
// counts only if the same router repeatedly answers for the classic hello right
// after staying silent for the hybrid one, more often if this path loses packets.
// And if the device is known to refuse, the hello did reach it: silence on the
// way can only be loss.
func locate(p path, maxHops int) trace {
	t := trace{classic: map[int]outcome{}, hybrid: map[int]outcome{}}
	expiries := false
	probes, lost := 0, 0 // classic probes to hops that do report expiry
	for t.dist = 1; t.dist <= maxHops; t.dist++ {
		r := p.classic(t.dist)
		retried := r == silent || r == unmeasured
		if retried {
			p.pause()
			r = p.classic(t.dist)
		}
		if r == expired {
			probes++
			if retried {
				probes++
				lost++
			}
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

	// passes tells whether the hybrid hello really gets to expire at hop h rather
	// than being refused before. Two answers of a kind decide.
	passes := func(h int) bool {
		blocked, alive := 0, 0
		for range 6 {
			switch r := p.hybrid(h); {
			case r.blocked():
				blocked++
			case r == expired:
				alive++
			}
			if blocked == 2 || alive == 2 {
				break
			}
		}
		return blocked < 2
	}
	// confirmations is how many misleading silences in a row are less likely than
	// one in a thousand, given the loss seen so far.
	confirmations := func() int {
		rate := (float64(lost) + 0.5) / float64(probes+2)
		return min(8, max(2, int(math.Ceil(math.Log(0.001)/math.Log(rate)))))
	}
	// settle measures hop h until the answer can be trusted. seen is the number
	// of expiries already reported there. It returns silent only with proof, and
	// unmeasured if there is too much loss.
	settle := func(h, seen int) outcome {
		r := p.hybrid(h)
		if r.blocked() && passes(h) {
			r = p.hybrid(h)
		}
		if p.refuses {
			for try := 0; try < 2 && (r == silent || r == unmeasured); try++ {
				p.pause()
				r = p.hybrid(h)
			}
			return r
		}
		if (r != silent && r != unmeasured) || t.classic[h] != expired {
			return r
		}
		// Weigh expiries against silences: a stray must not outvote them.
		for alive, good, try := seen, 0, 0; try < 20; try++ {
			p.pause()
			switch r = p.hybrid(h); r {
			case unmeasured:
			case silent:
				probes++
				if p.classic(h) != expired {
					lost++
				} else if good++; good >= confirmations()+2*(alive-seen) {
					return silent
				}
			case expired:
				if alive++; alive >= 2 && alive > good {
					return expired
				}
			default:
				return r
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
			r := settle(a, 1)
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
	for h := 1; h <= t.dist; h++ {
		r := settle(h, 0)
		if t.classic[h] == expired && !p.refuses {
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
		case r.blocked():
			for h > 1 && !passes(h-1) {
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
	if p.refuses {
		t.why = "the failure is not reproducible"
		return t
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
			return nil, fmt.Sprintf("two failing paths are blocked at different places: hops %d-%d (%s) and hops %d-%d (%s)",
				best.low, best.high, best.evidence, p.low, p.high, p.evidence)
		}
	}
	if best != nil {
		return best, ""
	}
	return nil, why
}
