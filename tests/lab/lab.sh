#!/bin/bash
# Builds the lab, copies this project into the machine, builds it there and runs the cases.
# usage: lab.sh [static] [case...]   (needs docker; the machine is a privileged container of its own;
# static runs the build that ships, static with musl, through the cases that depend on the build)
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
docker build -q -t scopewall-lab . > /dev/null
./up.sh
trap './down.sh' EXIT
COPYFILE_DISABLE=1 tar -C "$root" --exclude=./target --exclude=./.git -cf - . | docker exec -i scopewall-machine sh -c 'mkdir -p /work/scopewall && cd /work/scopewall && tar -xf - 2> /dev/null'
if [ "${1:-}" = static ]; then
  shift
  docker exec scopewall-machine sh -c 'cd /work/scopewall && cargo build --release --locked --target "$(uname -m)-unknown-linux-musl"'
  export BIN="/work/scopewall/target/$(docker exec scopewall-machine uname -m)-unknown-linux-musl/release/scopewall"
  [ $# -gt 0 ] || set -- review names ways_out ways_in user sudo
else
  docker exec scopewall-machine sh -c 'cd /work/scopewall && cargo build --locked'
fi
./run.sh "$@"
