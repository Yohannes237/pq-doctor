#!/bin/sh
# Record docs/demo.gif from a real run in the lab: router 3 resets every ClientHello
# that carries an ML-KEM key share. Needs ./build.sh and the pq-doctor-lab image.
set -eu
cd "$(dirname "$0")/.."
ARCH=$(docker version -f '{{.Server.Arch}}')
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
lab/in-lab.sh rst-mlkem@r3 python3 lab/demo.py "dist/pq-doctor-linux-$ARCH" > "$TMP/demo.cast"
docker run --rm --platform linux/amd64 -v "$TMP":/data "${AGG_IMAGE:-ghcr.io/asciinema/agg:latest}" \
  --quiet --theme github-dark --font-size 18 --idle-time-limit 2 --last-frame-duration 5 \
  /data/demo.cast /data/demo.gif
cp "$TMP/demo.gif" docs/demo.gif
