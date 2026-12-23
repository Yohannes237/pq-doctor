# Changelog

## v0.1.0
First release. pq-doctor finds out why, and at which hop, post-quantum TLS (X25519MLKEM768)
breaks on a network path.

- Tells apart blocked ML-KEM key shares, blocked large ClientHellos, and devices or servers
  that cannot read a ClientHello split over two TCP segments.
- Brackets the blocking device between two hops, without root.
- Detects faults that hit only some load-balanced paths.
- Text and JSON reports.

**Limits.** Validated in a lab of simulated faults, not yet against a commercial firewall.
Silent drops can be located on Linux only. IPv4 and TCP only, no Windows. See the README.

**macOS.** The binaries are not signed by an Apple developer account. macOS may block them if
you download them with a browser; `go install` avoids this.

Check a download with `shasum -a 256 --ignore-missing -c SHA256SUMS`.
