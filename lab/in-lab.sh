#!/bin/sh
# usage: in-lab.sh FAULT COMMAND...   run COMMAND on the client of a lab with FAULT
set -eu
cd "$(dirname "$0")/.."
F=$1; shift
exec docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --security-opt seccomp=unconfined \
  -v "$PWD":/app:ro pq-doctor-lab \
  sh -c 'f=$1; shift; sh lab/topology.sh "$f" && exec ip netns exec client setpriv --reuid=65534 --regid=65534 --clear-groups --bounding-set=-all "$@"' _ "$F" "$@"
