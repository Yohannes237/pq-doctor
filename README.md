# pq-doctor

Post-quantum TLS fails on your network. **Why, and at which hop?**

![OpenSSL only reports a reset; pq-doctor finds that ML-KEM is blocked around hop 3 or 4](docs/demo.gif)

<sub>A real run in the [lab](#lab), pauses shortened. Regenerate it with `docs/make-demo.sh`.</sub>

It also spots faults that hit only some load-balanced paths:

```
$ pq-doctor 10.0.4.2      # in the lab: router 3, on one of two paths, drops ML-KEM
pq-doctor 10.0.4.2:443 (10.0.4.2)  ClientHello: classic 261 B, X25519MLKEM768 1700 B

  1  10.0.0.2                 classic expired  hybrid expired
  2  10.0.1.2                 classic expired  hybrid expired
  3  10.0.2.2 | 10.0.5.2      classic expired  hybrid expired   <-- blocked around here
  4  10.0.3.2                 classic expired  hybrid silent    <-- blocked around here
  5  10.0.4.2                 classic ok       hybrid -

Cause:    the ML-KEM key share itself is blocked; same-size classic TLS passes
Affects:  9 of 12 connections - only some load-balanced paths are broken
Location: hop 3 or hop 4, or an invisible device between them
```

One static binary, no root, Go standard library only. Only test hosts you are allowed to test.

## Install and use

```
go install github.com/Yohannes237/pq-doctor@latest     # Go 1.24 or later
pq-doctor example.com
```

Or take a binary from the [releases](https://github.com/Yohannes237/pq-doctor/releases), or
build it yourself:

```
./build.sh                                  # needs only Docker; binaries go to dist/
dist/pq-doctor-darwin-arm64 example.com     # or -linux-amd64, -linux-arm64, -darwin-amd64
```

Flags: `-json`, `-max-hops N`, `-version`. Exit status: 0 post-quantum TLS works, 1 it does
not, 2 error.

## How it works
1. Open 12 connections with an X25519MLKEM768 ClientHello of at least 1700 bytes, about what
   browsers send. Several source ports, because load balancers may break only some paths.
2. On a failing path, compare with classic TLS padded to the same size, and classic TLS split
   over two segments. That gives the cause.
3. Open TCP normally, then lower the TTL so that only the ClientHello expires after *t* hops.
   The first *t* that triggers a refusal, or the last *t* a router still reports as expired,
   brackets the blocking device. One source port is reused throughout: same port, same path.
   A second failing port cross-checks the result.

A refusal must repeat to count. Silence counts only if the same router repeatedly answers for a
classic ClientHello right after; it could otherwise be packet loss or ICMP rate limiting. The
more loss, the more repetitions. The last hop reached must confirm too: after a loss in the TCP
handshake, a stray ACK can expire further on and pass for the ClientHello.

The answer is usually two neighbouring hops: a device may inspect packets before or after its
TTL check, and the outside cannot tell which. The range is wider if the routers in between do
not answer.

## Limits
- Silent drops are located on Linux only. On macOS only refusals can be, and that has not been
  tried against a real fault yet.
- Silent drops need routers that send ICMP time exceeded; otherwise the answer is "unknown".
- A firewall refusing with ICMP "administratively prohibited" cannot be located: the socket
  API reports it like an expired packet.
- A block on the last hop cannot be told apart from a faulty server.
- A device that waits for the whole ClientHello and then drops it silently may be misplaced.
- Per-packet load balancing, and NATs that change source ports between connections, defeat
  path pinning. Not in the lab.
- Heavy packet loss makes it slower, and a wrong answer is unlikely rather than impossible.
- Locating takes about 5 to 30 s in the lab, up to 2 min under heavy loss.
- IPv4 and TCP only. No Windows.
- Never tested against a real commercial firewall.

## Lab
A client, four routers and a server in network namespaces, with a fault at a known hop.
UNSURE means the tool declined to answer, WIDE that the range is right but too large, WRONG
that it misled you.

```
docker build -t pq-doctor-lab lab
python3 lab/run_tests.py            # every scenario once
python3 lab/run_tests.py 5 loss     # 5 rounds of the packet loss scenarios
python3 lab/run_tests.py 3 -loss    # 3 rounds of the others
```

`lab/from-host.sh FAULT` exposes a lab to a binary running on the host. `prototype/` is the
original Python version, kept for reference: it mishandles ICMP refusals and stray expiries.

## License
Apache-2.0. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and intended use.
