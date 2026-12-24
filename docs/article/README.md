# Which hop breaks post-quantum TLS? Locating middleboxes with TTL-limited ClientHellos

*Yohannes237, December 2026. Code: [pq-doctor](https://github.com/Yohannes237/pq-doctor), Apache-2.0.*

A post-quantum ClientHello no longer fits in one TCP segment, and some network devices mishandle it.
The user sees a timeout or a reset. Neither says which device is responsible.

This article describes how to find that device from the client, without root, by sending ClientHellos
that expire on the way. The principle is known from censorship measurement. Most of the work was in
the ways it gives a wrong answer, so most of the article is about those.

Everything here was measured in a lab with simulated faults. I have not tested it against a
commercial firewall yet.

## The problem

X25519MLKEM768 adds a 1,216-byte key share to the ClientHello. In my tests the classic hello is
261 bytes and the hybrid one is padded to 1,700, about what browsers send. With a usual
1,460-byte segment, that makes two segments.

This is ordinary traffic now. Cloudflare reported that most human-initiated traffic it served in late
October 2025 used post-quantum key agreement [1]. Go has enabled it by default since 1.24 [2].

Three different faults produce the same symptom:

| Fault | What the device does |
|---|---|
| No reassembly | Reads one segment and assumes it holds the whole hello |
| Size | Rejects a large hello, whatever it contains |
| Key share | Rejects the ML-KEM key share itself |

The first is the best documented. [tldr.fail](https://tldr.fail) keeps a list of affected products,
including some from Cisco, Palo Alto and Zscaler, many since patched [3].

## Finding the cause

On a connection where the hybrid hello fails and the classic one works, two more probes are enough:

| Classic hello, split over two segments | Classic hello, padded to the hybrid size | Cause |
|---|---|---|
| fails | any | No reassembly |
| works | fails | Size |
| works | works | Key share |

The order matters. A device that cannot reassemble also fails on the padded hello, so the split probe
must be read first.

## Finding the hop

Open the TCP connection normally. Then lower the TTL of the socket and send the hello. The handshake
has already crossed the whole path, so only the hello expires, at a hop we choose. Repeat with a
growing TTL, once with the classic hello and once with the hybrid one.

![Classic and hybrid hellos sent with TTL 1 to 5; from TTL 4 the hybrid one is stopped at router 3](fig1-method.png)

**Figure 1. The hybrid hello stops making progress at the firewall, while the classic one goes on.**
Triangles: where the classic hello expires, or the server at TTL 5. Discs: where the hybrid hello
expires. Cross: where it is dropped or reset. The firewall is on router 3 and filters forwarded
packets.

If the device answers with a reset, the first TTL that triggers it marks the place. If it drops
silently, the mark is the last TTL at which a router still reports the hybrid hello as expired. This
is the real output for a silent drop on router 3:

```
  1  10.0.0.2                 classic expired  hybrid expired
  2  10.0.1.2                 classic expired  hybrid expired
  3  10.0.2.2                 classic expired  hybrid expired   <-- blocked around here
  4  10.0.3.2                 classic expired  hybrid silent    <-- blocked around here
  5  10.0.4.2                 classic ok       hybrid -

Cause:    the ML-KEM key share itself is blocked; same-size classic TLS passes
Location: hop 3 or hop 4, or an invisible device between them
```

The answer is a pair of hops because a device may inspect a packet before or after its TTL check.
In the lab, a firewall on router 3 that filters before the check gives "hop 2 or hop 3". One that
filters after gives "hop 3 or hop 4". From outside, the first is indistinguishable from a
firewall on router 2 that filters after the check.

### Prior work

CenTrace [4] sends TTL-limited probes for a control domain, then for a test domain, to locate censorship
devices. OONI's `tlsmiddlebox` [5] repeats a TLS handshake with a growing TTL, for a control name and a
target name. Here the classic hello plays the role of the control. I know of two other tools that diagnose
hybrid TLS failures, [pqc-chaos](https://github.com/cyberdarwan/pqc-chaos) and
[mlmtu](https://github.com/yemsy26/mlmtu). Neither claims to locate them.

## Doing it without root

On Linux, an ordinary TCP socket can learn that its packet expired. With `IP_RECVERR` set, the kernel
turns an ICMP time exceeded into an `EHOSTUNREACH` on the next read. Without it, the error on an
established connection is only kept aside until a timeout [6].

The cost is that the socket gets an error number and nothing else. On an established TCP connection,
the kernel passes on neither the router's address nor the packet that expired. This has three consequences:

- Router addresses need separate UDP probes, as in traceroute.
- A firewall that refuses with ICMP "administratively prohibited" also yields `EHOSTUNREACH`. It looks
  like an expiry, so pq-doctor detects the case and declines to give a location.
- Nothing says *which* packet expired. That is the subject of the next section.

macOS does not report these errors to an ordinary TCP socket, so only refusals can be located there.

## Four ways to be wrong

### 1. The packet that expired was not the hello

In the lab with 5% loss, some probes said that the hello had passed a firewall that drops every one of
them. To isolate this, I put the firewall on router 3 and sent hybrid hellos with TTL 4. None can
reach router 4, so any reported expiry is false. I got 345 out of 2,256.

I then counted, in a separate run, the packets that reached router 4 with a TTL of 1. There were 219,
and all of them were bare ACKs.

The cause is the TCP handshake. If the server does not receive our final ACK, it sends its SYN-ACK again
after one second. Our kernel answers with another ACK, which leaves with the lowered TTL. It is
small, the firewall lets it through, and it expires on the next router.

![False expiries arrive at once or one second later after a slow handshake, and only one second later after a fast one](fig2-stray-ack.png)

**Figure 2. False expiries arrive either at once, after a slow handshake, or one second later.** Lab with
5% loss per link and direction, firewall on router 3, TTL 4, each probe watched for 1.5 s. Bars: number
of false expiries per 50 ms; bold numbers: total per group. Grey band: how long pq-doctor listens after
sending the first segment on this path. Raw data: [stray-ack.csv](stray-ack.csv).

Two rules follow. Give up on any handshake that takes long enough to include a retransmission, and stop
listening before the one-second timer. With both, the tool's own probe function gave no false expiry in
3,574 conclusive probes under the same conditions.

The second rule has a limit. The listening time grows with the round-trip time, and passes one second
when that exceeds about 400 ms. On such paths, only the repetitions described below protect the result.

### 2. The silence was not a drop

Routers may limit the rate of their ICMP errors [7]. Linux sends at most one time exceeded per second to a
given target by default [8]. With no loss at all, when I sent a classic hello right after a hybrid one to the
same router, the second got no answer in 192 of 456 cases.

So a silence means nothing by itself. It counts only if the same router then answers for a classic
hello. Even that pair can mislead when packets get lost. At a hop *before* the firewall, where the
hybrid hello should always expire:

| Loss per link and direction | Pairs | Hybrid silent, then classic expired |
|---:|---:|---:|
| 0% | 456 | 0 |
| 2% | 353 | 2 (0.6%) |
| 5% | 200 | 6 (3.0%) |

pq-doctor therefore estimates the loss as it goes and asks for more repetitions when it is high, aiming
for less than one chance in a thousand of being misled. If the device is known to send refusals, silence
before it is never used as evidence.

### 3. The probes took different paths

Load balancers usually pick a path from the addresses and ports. If each probe uses a new source port,
the result mixes several paths, and the fault may be on only one of them. pq-doctor first tries 12 source ports.
A fault on one of two equal paths is missed once in 4,096 runs. It then uses a single failing port for all
the measurements, and a second one as a cross-check.

Reusing a port quickly means closing with a reset, otherwise the old connection still holds it. That reset
must leave with the normal TTL, or the server keeps the session open.

This does not help against per-packet load balancing, or a NAT that changes the source port each time.

### 4. The second segment expired instead

The hybrid hello is two segments. A firewall may drop the large one and let the small one through, which then
expires further on. pq-doctor sends the first segment alone and waits before sending the rest. An expiry seen
only after that says nothing about the first segment, so it does not count.

## Results

The lab is a client, four routers and a server in Linux network namespaces, with 1 ms of delay per link.
Faults are `iptables` rules on a known router. The tool never sees the answer. There are 34 scenarios:
resets, silent drops, ICMP refusals, routers that do not answer, load balancing and packet loss.

In the last full campaign before release, all 213 runs gave the expected result. That includes 144 runs with
5% loss per link and direction, about 40% per round trip, of which 96 had a fault to locate. Earlier versions
did get some wrong, which is how I found several of the problems above.

213 out of 213 does not mean that errors are impossible. In unit tests that simulate 20% lost probes and 3%
stray answers, the location is still wrong in 0.3% of the runs for silent drops, and in 0.01% for refusals.

Locating a fault takes 5 to 30 seconds in the lab, and up to 2 minutes under heavy loss.

## Limits

- **No commercial firewall has been tested.** My `iptables` rules look at one packet at a time. A real device
  that reassembles the hello before deciding may behave differently.
- A device that waits for the whole hello and then drops it silently may be misplaced: its first segment can
  travel further than the decision point.
- Silent drops need Linux, and routers that send ICMP time exceeded. Otherwise the answer is "unknown".
- A block on the last hop cannot be told apart from a faulty server.
- IPv4 and TCP only. No QUIC.

## Reproduce it

```
git clone https://github.com/Yohannes237/pq-doctor && cd pq-doctor
./build.sh                          # needs only Docker
docker build -t pq-doctor-lab lab
python3 lab/run_tests.py            # every scenario once
```

If you run a network where post-quantum TLS fails, I would like to see the output of `pq-doctor -json`,
above all if it is wrong. Remove host names and addresses first, and only test hosts you are allowed to test.

*The code, the lab and this article were written with substantial help from Claude, an AI model.*

## References

1. Cloudflare, [State of the post-quantum Internet in 2025](https://blog.cloudflare.com/pq-2025/), October 2025.
2. [Go 1.24 release notes](https://go.dev/doc/go1.24), `crypto/tls`.
3. [tldr.fail](https://tldr.fail), "Known Incompatibilities".
4. R. Sundara Raman, M. Wang, J. Dalek, J. Mayer, R. Ensafi,
   [Network Measurement Methods for Locating and Examining Censorship Devices](https://doi.org/10.1145/3555050.3569133), CoNEXT 2022.
5. OONI, [ts-037-tlsmiddlebox](https://github.com/ooni/spec/blob/master/nettests/ts-037-tlsmiddlebox.md).
6. Linux 6.12, [`tcp_v4_err`](https://github.com/gregkh/linux/blob/v6.12/net/ipv4/tcp_ipv4.c) and `icmp_err_convert`.
7. [RFC 1812](https://www.rfc-editor.org/rfc/rfc1812), section 4.3.2.8.
8. Linux 6.12, [`icmp_ratelimit`](https://github.com/gregkh/linux/blob/v6.12/Documentation/networking/ip-sysctl.rst).
