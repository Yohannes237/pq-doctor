#!/bin/sh
# usage: from-host.sh FAULT   expose a lab on the container's own address, port 443,
# to test a binary running on the host. Two routers are added in front of r1.
# Prints the container id and address; stop it with: docker kill ID
set -eu
cd "$(dirname "$0")/.."
ID=$(docker run -d --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --security-opt seccomp=unconfined \
  -v "$PWD":/app:ro pq-doctor-lab sh -euc '
  sh lab/topology.sh "$1"
  ip link add h0 type veth peer name h1 netns client
  ip addr add 10.0.99.1/24 dev h0; ip link set h0 up
  ip -n client addr add 10.0.99.2/24 dev h1; ip -n client link set h1 up
  sysctl -qw net.ipv4.ip_forward=1; ip netns exec client sysctl -qw net.ipv4.ip_forward=1
  ip route add 10.0.4.0/24 via 10.0.99.2
  iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j DNAT --to 10.0.4.2
  iptables -t nat -A POSTROUTING -o h0 -j MASQUERADE
  ip netns exec client iptables -t nat -A POSTROUTING -o l0-a -j MASQUERADE
  touch /ready; exec sleep 600' _ "$1")
for _ in $(seq 50); do docker exec "$ID" test -e /ready 2>/dev/null && break; sleep 0.2; done
echo "$ID" "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$ID")"
