# trixie ships OpenSSL 3.5, the first LTS offering X25519MLKEM768 by default
FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    python3 openssl iproute2 iptables ethtool procps >/dev/null && rm -rf /var/lib/apt/lists/*
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 3650 -subj /CN=lab.test 2>/dev/null
WORKDIR /app
