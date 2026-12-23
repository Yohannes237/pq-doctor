// Command pq-doctor finds out why, and where on the path, post-quantum TLS breaks.
//
// It opens TCP normally, then lowers the TTL so that only the ClientHello
// expires after a given number of routers. The first TTL at which a reset comes
// back, or the last one at which a router still reports the segment expired,
// brackets the device that blocks it. No privileges are needed.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

var version = "dev" // set by build.sh

// versionString falls back on the module version recorded by go install.
func versionString() string {
	if bi, ok := debug.ReadBuildInfo(); ok && version == "dev" && strings.HasPrefix(bi.Main.Version, "v") {
		return bi.Main.Version
	}
	return version
}

var causes = map[string]string{
	"none":          "post-quantum TLS works on this path",
	"unreachable":   "even classic TLS fails; not a post-quantum problem",
	"no-reassembly": "a device or server cannot read a ClientHello split over two TCP segments",
	"size":          "large ClientHellos are blocked, with or without ML-KEM",
	"mlkem":         "the ML-KEM key share itself is blocked; same-size classic TLS passes",
}

func main() {
	fs := flag.NewFlagSet("pq-doctor", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	maxHops := fs.Int("max-hops", 24, "give up locating beyond this many routers (1-64)")
	showVersion := fs.Bool("version", false, "print the version")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "usage: pq-doctor [flags] host[:port]\n\n"+
			"Find out why, and at which hop, post-quantum TLS fails.\n"+
			"Only test hosts you are allowed to test.\n\n")
		fs.PrintDefaults()
		fmt.Fprint(fs.Output(), "\nexit status: 0 post-quantum TLS works, 1 it does not, 2 error\n")
	}
	var targets []string
	for args := os.Args[1:]; ; { // accept flags after the host too
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		targets, args = append(targets, fs.Arg(0)), fs.Args()[1:]
	}
	if *showVersion {
		fmt.Println("pq-doctor", versionString())
		return
	}
	if len(targets) != 1 || *maxHops < 1 || *maxHops > 64 {
		fs.Usage()
		os.Exit(2)
	}
	host, port, err := parseTarget(targets[0])
	var rep *report
	if err == nil {
		rep, err = diagnose(host, port, *maxHops)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pq-doctor:", err)
		os.Exit(2)
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", " ")
		e.Encode(rep)
	} else {
		render(os.Stdout, rep)
	}
	if rep.Cause != "none" {
		os.Exit(1)
	}
}

func parseTarget(s string) (host string, port int, err error) {
	if strings.Contains(s, "/") {
		return "", 0, fmt.Errorf("%q: give a host or host:port, not a URL", s)
	}
	if strings.Count(s, ":") > 1 {
		return "", 0, fmt.Errorf("%q: IPv6 is not supported yet", s)
	}
	host, portText := s, "443"
	if strings.Contains(s, ":") {
		if host, portText, err = net.SplitHostPort(s); err != nil {
			return "", 0, err
		}
	}
	port, err = strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || host == "" {
		return "", 0, fmt.Errorf("%q: invalid host or port", s)
	}
	return host, port, nil
}

func render(w io.Writer, r *report) {
	fmt.Fprintf(w, "pq-doctor %s (%s)  ClientHello: classic %d B, X25519MLKEM768 %d B\n\n",
		r.Target, r.IP, r.HelloBytes.Classic, r.HelloBytes.Hybrid)
	dash := func(o outcome) string {
		if o == unmeasured {
			return "-"
		}
		return string(o)
	}
	loc := r.Location
	for _, h := range r.Hops {
		addr := strings.Join(h.Addresses, " | ")
		if addr == "" {
			addr = "*"
		}
		line := fmt.Sprintf("%3d  %-24s classic %-8s hybrid %-8s", h.TTL, addr, dash(h.Classic), dash(h.Hybrid))
		if loc != nil && loc.Low <= h.TTL && h.TTL <= loc.High {
			line += "  <-- blocked around here"
		}
		fmt.Fprintln(w, strings.TrimRight(line, " "))
	}
	if len(r.Hops) > 0 {
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "Cause:   ", causes[r.Cause])
	if f := r.Flows; f != nil && f.PQBlocked > 0 && f.PQBlocked < f.Tested {
		fmt.Fprintf(w, "Affects:  %d of %d connections - only some load-balanced paths are broken\n", f.PQBlocked, f.Tested)
	}
	if f := r.Flows; f != nil && f.AllBlocked > 0 {
		fmt.Fprintf(w, "Warning:  %d of %d connections failed even with classic TLS\n", f.AllBlocked, f.Tested)
	}
	if loc != nil {
		name := func(h int) string {
			if h == 0 {
				return "this machine"
			}
			return fmt.Sprint("hop ", h)
		}
		end := ""
		if loc.LastHop {
			end = " (the last router or the server itself)"
		}
		if loc.High-loc.Low > 1 {
			fmt.Fprintf(w, "Location: somewhere from %s to %s%s; the routers in between did not answer\n",
				name(loc.Low), name(loc.High), end)
		} else {
			fmt.Fprintf(w, "Location: %s or %s, or an invisible device between them%s\n", name(loc.Low), name(loc.High), end)
		}
	} else if r.Note != "" {
		fmt.Fprintln(w, "Location: unknown -", r.Note)
	}
}
