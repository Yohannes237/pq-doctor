#!/bin/sh
# usage: release.sh vX.Y.Z   test, build and pack the release archives in release/
set -eu
cd "$(dirname "$0")"
V=${1:-}
echo "$V" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || { echo "usage: release.sh vX.Y.Z" >&2; exit 2; }
# notes: the section of the changelog about this version
rm -rf release && mkdir release
awk -v h="## $V" '$0 == h || index($0, h " ") == 1 {on=1; next} /^## /{on=0} on' CHANGELOG.md > release/NOTES.md
grep -q '[^[:space:]]' release/NOTES.md || { echo "no section for $V in CHANGELOG.md" >&2; exit 1; }

# a fixed compiler version, so that anyone can rebuild identical binaries
VERSION=$V GO_IMAGE=${GO_IMAGE:-golang:1.27.5-trixie} ./build.sh
for t in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  d=release/pq-doctor-$V-$t
  mkdir "$d"
  cp "dist/pq-doctor-$t" "$d/pq-doctor"
  cp LICENSE NOTICE README.md "$d/"
  COPYFILE_DISABLE=1 tar -C release -czf "$d.tar.gz" "$(basename "$d")"
  rm -r "$d"
done
(cd release && shasum -a 256 *.tar.gz > SHA256SUMS && cat SHA256SUMS)
