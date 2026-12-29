#!/bin/bash
# usage: run.sh [case...]   (needs the lab: up.sh, and the project copied into the machine)
cd "$(dirname "$0")"
. ./lib.sh
. ./cases.sh
. ./review.sh
lab_dns
m sh -c "rm -f /tmp/lab/*.jsonl; rm -rf /tmp/lab/*.code"
trap 'real_dns' EXIT
if [ $# -eq 0 ]; then set -- all; fi
for name in "$@"; do "case_$name"; done
summary
