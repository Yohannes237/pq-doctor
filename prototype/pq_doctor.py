#!/usr/bin/env python3
"""pq-doctor: find out why, and where on the path, post-quantum TLS breaks.

Prototype. Unprivileged, standard library only. Needs OpenSSL >= 3.5.

Principle: open TCP normally, then lower the socket TTL so that only the
ClientHello expires after t routers. The first t at which a reset comes back,
or the last t at which a router still reports the segment expired, brackets
the device that blocks it.

Load balancers pick a path from addresses and ports, so every measurement of a
path reuses one source port. Otherwise probes would mix several paths.
"""
import argparse, errno, json, socket, ssl, struct, sys, time
from concurrent.futures import ThreadPoolExecutor

LINUX = sys.platform.startswith("linux")
IP_RECVERR, MSG_ERRQUEUE = 11, 0x2000
FLOWS = 12          # source ports tried; a fault on half the paths is missed 1 time in 4096
OK, RESET, ALERT, EXPIRED, SILENT = "ok", "reset", "alert", "expired", "silent"


# --- ClientHello construction ------------------------------------------------
def client_hello(host, classic):
    ctx = ssl.create_default_context()
    if classic:
        ctx.set_ecdh_curve("X25519")
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(i, o, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return o.read()


def pad(hello, size):
    """Grow a ClientHello to `size` bytes with the RFC 7685 padding extension,
    replacing the one OpenSSL may already have put there."""
    p = 5 + 4 + 2 + 32
    p += 1 + hello[p]                                  # session id
    p += 2 + int.from_bytes(hello[p:p + 2], "big")     # cipher suites
    p += 1 + hello[p]                                  # compression
    head, q, exts = hello[5:p], p + 2, b""
    while q < len(hello):
        kind, n = struct.unpack("!HH", hello[q:q + 4])
        if kind != 21:
            exts += hello[q:q + 4 + n]
        q += 4 + n
    n = size - 5 - len(head) - 2 - len(exts) - 4
    if n < 0:
        raise ValueError("target size too small")
    exts += struct.pack("!HH", 21, n) + bytes(n)
    body = head[4:] + struct.pack("!H", len(exts)) + exts
    return hello[:3] + struct.pack("!H", len(body) + 4) + b"\x01" + len(body).to_bytes(3, "big") + body


# --- One probe ---------------------------------------------------------------
def connect(ip, port, sport, timeout=4):
    for _ in range(3):                          # the SYN or its answer may get lost
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", sport))
            s.settimeout(timeout)
            s.connect((ip, port))
            return s
        except OSError as e:
            s.close()
            err = e
            if e.errno in (errno.EADDRNOTAVAIL, errno.EADDRINUSE):
                time.sleep(1)                   # port still held by the last connection
    raise err


def hang_up(s):
    """Close with a reset: frees the port at once, leaves no session on the server."""
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    s.close()


def free_ports(n):
    socks = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(n)]
    for s in socks:
        s.bind(("", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def probe(ip, port, sport, hello, wait, ttl=None, split=None):
    """Send `hello` from source port `sport`, return the outcome. First segment goes out alone so
    that an expiry notice is about it and not about the small second segment."""
    try:
        s = connect(ip, port, sport)
    except OSError:
        return SILENT
    default_ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if LINUX:
            s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
        if ttl:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        cut = split or s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
        parts = [p for p in (hello[:cut], hello[cut:]) if p]
        for k, part in enumerate(parts):
            last = k == len(parts) - 1
            s.settimeout(wait if last else (wait / 2 if ttl else 0.05))
            try:
                s.sendall(part)
                d = s.recv(7)
                if d[:1] == b"\x16":
                    return OK
                return ALERT if d[:1] == b"\x15" else RESET
            except TimeoutError:
                continue
            except (ConnectionResetError, BrokenPipeError):
                return RESET
            except OSError:
                if k == 0 and ttl:
                    return EXPIRED              # ICMP time exceeded for segment 1
                if not ttl:
                    return SILENT
        return SILENT
    finally:
        try:                                    # the reset must reach the server
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, default_ttl)
        except OSError:
            pass
        hang_up(s)


def hop_addresses(ip, hops, wait):
    """Router addresses per hop, from unprivileged UDP probes (Linux only).
    Several flows, so a load-balanced hop shows all its routers."""
    found = {t: set() for t in range(1, hops)}
    if not LINUX:
        return found

    def one(job):
        ttl, flow = job
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            s.connect((ip, 33434 + flow))
            s.send(b"pq-doctor")
            end = time.monotonic() + wait
            while time.monotonic() < end:
                try:
                    for lvl, typ, data in s.recvmsg(256, 512, MSG_ERRQUEUE | socket.MSG_DONTWAIT)[1]:
                        if lvl == 0 and typ == IP_RECVERR and data[4] == 2 and data[5] == 11:
                            found[ttl].add(socket.inet_ntoa(data[20:24]))
                            return
                except OSError:
                    time.sleep(0.02)
    with ThreadPoolExecutor(16) as ex:
        list(ex.map(one, [(t, f) for f in range(6) for t in found]))
    return found


# --- Localisation ------------------------------------------------------------
def locate(send_small, send_bad, max_hops):
    """Walk one path. Return (low, high, evidence, distance, control, failing).
    The blocking device is hop `low`, hop `high`, or something invisible between
    them; low 0 is this machine. low None means the evidence is too weak.

    An ICMP expiry or a reset is proof. Silence is not: it can be packet loss or
    ICMP rate limiting. It counts only if, twice, the same router answers for the
    small hello right after staying silent for the failing one."""
    control, failing = {}, {}
    for t in range(1, max_hops + 1):
        control[t] = send_small(t)
        if control[t] == SILENT:
            time.sleep(1.1)                     # the usual ICMP limit is one per second
            control[t] = send_small(t)
        if control[t] in (OK, RESET, ALERT):
            break
    dist = t
    if control[dist] != OK:
        return None, "server further than --max-hops, or path changed", None, dist, control, failing
    while dist > 1 and control[dist - 1] == SILENT:     # lost at the true distance?
        if OK not in [send_small(dist - 1) for _ in range(2)]:
            break
        dist -= 1
        control[dist] = OK

    def resets(t):
        """A blocking device resets every time; a stray reset does not repeat."""
        return sum(send_bad(t) in (RESET, ALERT) for _ in range(3)) >= 2

    alive = 0
    for t in range(1, dist + 1):
        r = send_bad(t)
        if r in (RESET, ALERT) and not resets(t):
            r = send_bad(t)
        if r == SILENT and control[t] == EXPIRED:
            good = 0
            for _ in range(6):
                time.sleep(1.1)
                r = send_bad(t)
                if r != SILENT:
                    break
                good += send_small(t) == EXPIRED
                if good == 2:
                    failing[t] = SILENT
                    return alive, t, "silence", dist, control, failing
            else:
                failing[t] = SILENT
                return None, "too much loss to conclude", None, dist, control, failing
        failing[t] = r
        if r == EXPIRED:
            alive = t
        elif r in (RESET, ALERT):
            while t - 1 > alive and resets(t - 1):
                t -= 1
                failing[t] = RESET
            return t - 1, t, "reset", dist, control, failing
        elif r == OK:
            return None, "the failure is not reproducible", None, dist, control, failing
    if EXPIRED not in control.values():
        return None, "silent drop, and routers do not report expiry", None, dist, control, failing
    return alive, dist, "silence", dist, control, failing


def diagnose(host, port, max_hops):
    ip = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    small, hybrid = client_hello(host, True), client_hello(host, False)
    if b"\x11\xec\x04\xc0" not in hybrid:
        sys.exit("this Python's OpenSSL does not offer X25519MLKEM768 (needs OpenSSL >= 3.5)")
    out = {"target": f"{host}:{port}", "ip": ip, "hello_bytes": {"classic": len(small), "hybrid": len(hybrid)},
           "location": None}
    ports = free_ports(FLOWS)
    rtts = []
    for sp in ports[:3]:
        t0 = time.monotonic()
        try:
            c = connect(ip, port, sp)
            rtts.append(time.monotonic() - t0)
            hang_up(c)
        except OSError:
            pass
    if not rtts:
        return out | {"cause": "unreachable"}
    wait = min(3.0, max(0.6, 5 * min(rtts)))

    def full(sp, hello, **kw):
        """Best of three on one path: a real block fails every time, loss does not."""
        for _ in range(3):
            r = probe(ip, port, sp, hello, wait * 2, **kw)
            if r == OK:
                break
        return r

    # 1. which paths fail, and is it really about post-quantum?
    def flow(sp):
        r = full(sp, hybrid)
        return sp, r, OK if r == OK else full(sp, small)
    with ThreadPoolExecutor(FLOWS) as ex:
        flows = list(ex.map(flow, ports))
    bad = [sp for sp, h, c in flows if h != OK and c == OK]
    out["flows"] = {"tested": FLOWS, "pq_blocked": len(bad), "all_blocked": sum(c != OK for _, _, c in flows)}
    if not bad:
        return out | {"cause": "unreachable" if out["flows"]["all_blocked"] == FLOWS else "none"}

    # 2. what exactly fails on such a path?
    padded = full(bad[0], pad(small, len(hybrid)))
    split = full(bad[0], small, split=100)
    out["variants"] = {"padded_classic": padded, "split_classic": split}
    out["cause"] = "no-reassembly" if split != OK else "size" if padded != OK else "mlkem"

    # 3. where? measure two failing paths, one after the other
    results = []
    for sp in bad[:2]:
        results.append(locate(lambda t: probe(ip, port, sp, small, wait, ttl=t),
                              lambda t: probe(ip, port, sp, hybrid, wait, ttl=t), max_hops))
        if EXPIRED not in results[0][4].values() and results[0][0] is None:
            break                               # routers are mute: a second path will not help
    lo, hi, how, dist, control, failing = results[0]
    time.sleep(1.1)                             # let ICMP rate limits recover
    addr = hop_addresses(ip, dist, wait)
    addr[dist] = {ip}
    out["hops"] = [{"ttl": t, "addresses": sorted(addr[t]), "classic": control.get(t), "hybrid": failing.get(t)}
                   for t in range(1, dist + 1)]
    known = {r[:4] for r in results if r[0] is not None}
    if len(known) == 2:                         # one range inside the other: keep the narrower
        x, y = sorted(known, key=lambda k: k[1] - k[0])
        if x[3] == y[3] and y[0] <= x[0] and x[1] <= y[1]:
            known = {x}
    if len(known) == 1:
        lo, hi, how, dist = known.pop()
        out["location"] = {"low": lo, "high": hi, "evidence": how, "last_hop": hi == dist}
    elif known:
        out["note"] = "two failing paths are blocked at different places: " + ", ".join(
            f"hops {k[0]}-{k[1]}" for k in sorted(known))
    else:
        out["note"] = hi
    if full(bad[0], small) != OK:
        out["location"], out["note"] = None, "classic TLS stopped working during the test: rate limited?"
    return out


CAUSE = {
    "none": "post-quantum TLS works on this path",
    "unreachable": "even classic TLS fails; not a post-quantum problem",
    "no-reassembly": "a device or server cannot read a ClientHello split over two TCP segments",
    "size": "large ClientHellos are blocked, with or without ML-KEM",
    "mlkem": "the ML-KEM key share itself is blocked; same-size classic TLS passes",
}


def render(r):
    print(f"pq-doctor {r['target']} ({r['ip']})  ClientHello: classic {r['hello_bytes']['classic']} B, "
          f"X25519MLKEM768 {r['hello_bytes']['hybrid']} B\n")
    loc = r["location"]
    for h in r.get("hops", []):
        mark = "  <-- blocked around here" if loc and loc["low"] <= h["ttl"] <= loc["high"] else ""
        print(f"{h['ttl']:>3}  {' | '.join(h['addresses']) or '*':<24} classic {h['classic'] or '-':<8} "
              f"hybrid {h['hybrid'] or '-':<8}{mark}")
    print(("\n" if r.get("hops") else "") + f"Cause:    {CAUSE[r['cause']]}")
    f = r.get("flows")
    if f and 0 < f["pq_blocked"] < f["tested"]:
        print(f"Affects:  {f['pq_blocked']} of {f['tested']} connections - only some load-balanced paths are broken")
    if f and f["all_blocked"]:
        print(f"Warning:  {f['all_blocked']} of {f['tested']} connections failed even with classic TLS")
    if loc:
        name = lambda t: "this machine" if t == 0 else f"hop {t}"
        end = " (the last router or the server itself)" if loc["last_hop"] else ""
        print(f"Location: {name(loc['low'])} or {name(loc['high'])}, or an invisible device between them{end}")
    elif r.get("note"):
        print(f"Location: unknown - {r['note']}")


def main():
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("target", help="host or host:port (only test hosts you are allowed to)")
    a.add_argument("--max-hops", type=int, default=24)
    a.add_argument("--json", action="store_true")
    a = a.parse_args()
    host, _, port = a.target.partition(":")
    r = diagnose(host, int(port or 443), a.max_hops)
    print(json.dumps(r, indent=1)) if a.json else render(r)
    sys.exit(0 if r["cause"] == "none" else 1)


if __name__ == "__main__":
    main()
