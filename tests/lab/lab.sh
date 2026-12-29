#!/bin/bash
# Builds the lab, copies this project into the machine, builds it there and runs the cases.
# usage: lab.sh [case...]   (needs docker; the machine is a privileged container of its own)
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
docker build -q -t scopewall-lab . > /dev/null
./up.sh
trap './down.sh' EXIT
COPYFILE_DISABLE=1 tar -C "$root" --exclude=./target --exclude=./.git -cf - . | docker exec -i scopewall-machine sh -c 'mkdir -p /work/scopewall && cd /work/scopewall && tar -xf - 2> /dev/null'
docker exec scopewall-machine sh -c 'cd /work/scopewall && cargo build --locked'
./run.sh "$@"
