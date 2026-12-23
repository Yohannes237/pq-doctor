#!/bin/sh
# client - r1 - r2 - r3 - r4 - server, one network namespace each.
# With +ecmp, r2 balances flows between r3 and r3x; with +ecmp-long the second
# branch is one hop longer (r3x - r3y).
# With +rpfilter, routers drop packets from sources they have no route to. That mutes
# the ICMP errors of the second branch, which r1 does not know about.
# usage: topology.sh FAULT[+lossN][+ecmp|+ecmp-long][+rpfilter]
#   FAULT = none | KIND@rN | KIND@r3,r3x | server-single-read ; N = % per link and direction
set -eu
SPEC=$1; FAULT=${SPEC%%+*}; LOSS=0; ECMP=; RPF=0
for o in $(echo "$SPEC" | tr + ' '); do
  case $o in rpfilter) RPF=2 ;; loss*) LOSS=${o#loss} ;; ecmp) ECMP=r3x ;; ecmp-long) ECMP="r3x r3y" ;; esac
done
mount -o remount,rw /proc/sys   # container-local; needed for ip_forward
NODES="client r1 r2 r3 r4 server $ECMP"
for n in $NODES; do
  ip netns add $n; ip -n $n link set lo up
  # set explicitly: the default comes from the host and differs between distributions
  ip netns exec $n sysctl -qw net.ipv4.conf.all.rp_filter=$RPF net.ipv4.conf.default.rp_filter=$RPF
done
i=0; prev=client
for n in r1 r2 r3 r4 server; do
  ip link add l$i-a netns $prev type veth peer name l$i-b netns $n
  ip -n $prev addr add 10.0.$i.1/24 dev l$i-a; ip -n $n addr add 10.0.$i.2/24 dev l$i-b
  ip -n $prev link set l$i-a up; ip -n $n link set l$i-b up
  # no offload: segments on the wire look like they would on real Ethernet
  ip netns exec $prev ethtool -K l$i-a tso off gso off gro off >/dev/null 2>&1
  ip netns exec $n ethtool -K l$i-b tso off gso off gro off >/dev/null 2>&1
  prev=$n; i=$((i+1))
done
ip -n client route add default via 10.0.0.2
ip -n server route add default via 10.0.4.1
for k in 1 2 3 4; do
  ip netns exec r$k sysctl -qw net.ipv4.ip_forward=1
  for d in 0 1 2 3 4; do
    if [ $d -gt $k ]; then ip -n r$k route add 10.0.$d.0/24 via 10.0.$k.2
    elif [ $d -lt $((k-1)) ]; then ip -n r$k route add 10.0.$d.0/24 via 10.0.$((k-1)).1; fi
  done
done
if [ -n "$ECMP" ]; then
  j=5; prev=r2
  for n in $ECMP r4; do
    ip link add l$j-a netns $prev type veth peer name l$j-b netns $n
    ip -n $prev addr add 10.0.$j.1/24 dev l$j-a; ip -n $n addr add 10.0.$j.2/24 dev l$j-b
    ip -n $prev link set l$j-a up; ip -n $n link set l$j-b up
    ip netns exec $prev ethtool -K l$j-a tso off gso off gro off >/dev/null 2>&1
    ip netns exec $n ethtool -K l$j-b tso off gso off gro off >/dev/null 2>&1
    prev=$n; LASTJ=$j; j=$((j+1))
  done
  j=5
  for n in $ECMP; do
    ip netns exec $n sysctl -qw net.ipv4.ip_forward=1
    ip -n $n route add 10.0.0.0/23 via 10.0.$j.1
    ip -n $n route add 10.0.4.0/24 via 10.0.$((j+1)).2
    j=$((j+1))
  done
  # Hash on addresses, protocol and ports (fields 0x37), as real routers do. Policy 1
  # would reuse the sender's random socket hash, which leaks across namespaces.
  ip netns exec r2 sysctl -qw net.ipv4.fib_multipath_hash_policy=3 net.ipv4.fib_multipath_hash_fields=55
  ip netns exec r4 sysctl -qw net.ipv4.fib_multipath_hash_policy=3 net.ipv4.fib_multipath_hash_fields=55
  ip -n r2 route replace 10.0.4.0/24 nexthop via 10.0.2.2 nexthop via 10.0.5.2
  ip -n r4 route replace 10.0.0.0/24 nexthop via 10.0.3.1 nexthop via 10.0.$LASTJ.1
fi
# 1 ms per link: with no latency at all, ICMP errors come back while the kernel still
# holds the socket and are ignored until the retransmission.
for n in $NODES; do for l in $(ip -n $n -o link | grep -o 'l[0-9]-[ab]' | sort -u); do
  ip netns exec $n tc qdisc add dev $l root netem delay 1ms loss $LOSS%
done; done
KIND=${FAULT%@*}; WHERES=$(echo "${FAULT#*@}" | tr , ' ')
BIG="-p tcp --dport 443 -m length --length 1400:65535"
# 0x11ec followed by 0x04c0 (1216) = the ML-KEM key_share entry
PQ="-p tcp --dport 443 -m string --algo bm --hex-string |11ec04c0|"
RST="-j REJECT --reject-with tcp-reset"
fw() { for w in $WHERES; do ip netns exec $w iptables -w "$@"; done; }
case $KIND in
  none|server-single-read) ;;
  rst-size)     fw -A FORWARD $BIG $RST ;;
  rst-mlkem)    fw -A FORWARD $PQ $RST ;;
  drop-size)    fw -A FORWARD $BIG -j DROP ;;
  drop-mlkem)   fw -A FORWARD $PQ -j DROP ;;
  # refused with an ICMP error: port unreachable, or administratively prohibited
  icmp-port)    fw -A FORWARD $BIG -j REJECT --reject-with icmp-port-unreachable ;;
  icmp-admin)   fw -A FORWARD $BIG -j REJECT --reject-with icmp-admin-prohibited ;;
  drop-early)   fw -t mangle -A PREROUTING $BIG -j DROP ;;   # inspected before the TTL check
  drop-noicmp)  fw -A FORWARD $BIG -j DROP
                for k in 1 2 3 4; do ip netns exec r$k iptables -w -A OUTPUT -p icmp -j DROP; done ;;
  *) echo "unknown fault $FAULT" >&2; exit 2 ;;
esac
MODE=normal; [ "$KIND" = server-single-read ] && MODE=single-read
ip netns exec server python3 /app/lab/server.py $MODE </dev/null >/dev/null 2>&1 &
for _ in $(seq 50); do
  ip netns exec server ss -Htln 'sport = :443' | grep -q . && exit 0; sleep 0.1
done
echo "lab server did not start" >&2; exit 1
