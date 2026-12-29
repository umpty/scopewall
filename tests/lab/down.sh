#!/bin/bash
cd "$(dirname "$0")"
. ./lib.sh
for n in swl-dns swl-in swl-out "$MACHINE"; do docker rm -f $n >/dev/null 2>&1 || true; done
docker network rm swlab >/dev/null 2>&1 || true
