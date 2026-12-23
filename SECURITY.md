# Security policy

## Reporting a vulnerability
Please use GitHub's private reporting: the **Security** tab, then **Report a vulnerability**.
Do not open a public issue. Only the latest version is supported.

## Intended use
pq-doctor diagnoses connection failures on networks and servers you run or are allowed to test.
It opens a few dozen TCP connections to one host and port, sends well-formed TLS ClientHellos,
and never completes a handshake or sends application data. It has no mass scanning mode, and
pull requests adding one will be declined.

A report shows internal router addresses. Remove them before sharing it publicly.
