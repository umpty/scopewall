#!/bin/bash
# Helpers for the lab: one machine container that runs scopewall, and listener containers on a network of its own.
MACHINE=${MACHINE:-scopewall-machine}
WORK=${WORK:-/work/scopewall}
BIN=${BIN:-$WORK/target/debug/scopewall}
IN4="10.77.7.11 10.77.7.12 10.77.7.13"
OUT4="10.77.7.21 10.77.7.22 10.77.7.23"
IN6="fd77:77:77::11 fd77:77:77::12 fd77:77:77::13"
OUT6="fd77:77:77::21 fd77:77:77::22 fd77:77:77::23"
PASSED=0
FAILED=0

lab_dns() { m sh -c 'cp /etc/resolv.conf /tmp/resolv.real 2>/dev/null; echo "nameserver 10.77.7.5" > /etc/resolv.conf'; }
real_dns() { m sh -c '[ -f /tmp/resolv.real ] && cat /tmp/resolv.real > /etc/resolv.conf'; }
m() { docker exec -i "$MACHINE" "$@"; }
msh() { docker exec -i "$MACHINE" sh -c "$1"; }
sw() { docker exec -i -w /tmp "$MACHINE" "$BIN" "$@"; }
swuser() { docker exec -i -w /tmp -e SUDO_UID=1000 -e SUDO_GID=1000 -e SUDO_USER=tester "$MACHINE" "$BIN" "$@"; }
write_scope() { m sh -c "mkdir -p /tmp/lab && cat > /tmp/lab/$1 && chmod 644 /tmp/lab/$1"; }

ok() { PASSED=$((PASSED + 1)); echo "ok   $1"; }
bad() { FAILED=$((FAILED + 1)); echo "FAIL $1"; [ -n "${2:-}" ] && echo "$2" | sed 's/^/       /' | head -${LINES_SHOWN:-25}; return 0; }
# expect "description" condition-command...
expect() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
expect_eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected: $3
got: $2"; fi; }

machine_mac() { m sh -c "ip -j addr | jq -r '.[] | select(.addr_info[]? | .local==\"10.77.7.2\") | .address' | head -1"; }

ensure_listeners() {
  docker exec swl-in pgrep -f listen.py >/dev/null || docker exec -d swl-in python3 /listen.py /heard.log $IN4 $IN6
  docker exec swl-out pgrep -f listen.py >/dev/null || docker exec -d swl-out python3 /listen.py /heard.log $OUT4 $OUT6
  docker exec swl-dns pgrep -f dns.py >/dev/null || docker exec -d swl-dns python3 /dns.py
}

listeners_reset() {
  ensure_listeners
  for c in swl-in swl-out; do docker exec "$c" sh -c ': > /heard.log; pkill tcpdump; rm -f /cap.pcap'; done
  local mac; mac=$(machine_mac)
  local c hosts address
  for c in swl-in swl-out; do
    if [ "$c" = swl-in ]; then hosts="$IN4 $IN6"; else hosts="$OUT4 $OUT6"; fi
    local to=""
    for address in $hosts; do to="${to:+$to or }dst host $address"; done
    docker exec -d "$c" tcpdump -U -n -i eth0 -w /cap.pcap "ether src $mac and not arp and ($to)"
  done
  sleep 1
}
heard() { docker exec "$1" cat /heard.log 2>/dev/null; }
captured() { sleep 0.5; docker exec "$1" tcpdump -nr /cap.pcap 2>/dev/null | wc -l | tr -d ' '; }
captured_lines() { sleep 0.5; docker exec "$1" tcpdump -nr /cap.pcap 2>/dev/null; }

# a snapshot of everything that scopewall could leave behind on the machine
snapshot() {
  local all
  all=$(m sh -c '
    echo "--- links"; ip -d link show | grep -v "link/ether\|promiscuity\|minmtu\|numtxqueues\|gso_\|tso_\|gro_\|parentbus\|parentdev" | sed "s/@if[0-9]*//"
    echo "--- addr"; ip addr show | grep -E "inet" | sed "s/ scope.*//"
    echo "--- routes4"; ip -4 route show table all | sort
    echo "--- routes6"; ip -6 route show table all | grep -v "^fe80\|^ff00\|^local fe80\|^multicast" | sort
    echo "--- rules"; ip rule show; ip -6 rule show
    echo "--- nft"; nft list ruleset
    echo "--- netns"; ls /run/netns 2>/dev/null | sort; ls -la /proc/self/ns/net | sed "s/.*-> //"
    echo "--- sysctl"; sysctl -a 2>/dev/null | grep -E "^net\.(ipv4|ipv6)\.(ip_forward|conf\.(all|default|eth[0-9])\.)" | sort
    echo "--- mounts"; sed "s/ [^ ]* [^ ]* [^ ]* [0-9] [0-9]$//" /proc/mounts | sort
    echo "--- files"; ls -A /run 2>/dev/null | sort; ls -A /tmp | grep -v "^lab$\|^\.\|agent\|resolv\|^cargo" | sort
    echo "--- neighbours"; ip neigh show | grep -v "^fe80" | sed "s/ .*//" | sort
  ')
  if [ -n "${SNAP_NO_NEIGH:-}" ]; then printf '%s\n' "$all" | sed '/^--- neighbours/,$d'; else printf '%s\n' "$all"; fi
}

leftover_processes() {
  m sh -c 'ps -eo pid,args | grep -E "scopewall|__wall|__jail|__init|ip -batch|nft -f" | grep -v grep | grep -v "docker exec" | grep -v defunct || true'
}

expect_same() {
  if [ "$2" = "$3" ]; then ok "$1"; else
    bad "$1" "$(diff <(echo "$3") <(echo "$2") | head -20)"
  fi
}

# the kernel removes a network and its links a moment after the last process in it is gone
expect_clean() {
  local what=$1 base=$2 started=$SECONDS now
  while true; do
    now=$(snapshot)
    if [ "$now" = "$base" ]; then ok "$what (settled in $((SECONDS - started)) s)"; return 0; fi
    if [ $((SECONDS - started)) -ge 15 ]; then bad "$what" "$(diff <(echo "$base") <(echo "$now") | head -20)"; return 0; fi
    sleep 0.5
  done
}

has_all() { local text=$1 pattern; shift; for pattern in "$@"; do printf '%s\n' "$text" | grep -q -- "$pattern" || return 1; done; }
has_none() { local text=$1 pattern; shift; for pattern in "$@"; do ! printf '%s\n' "$text" | grep -q -- "$pattern" || return 1; done; }

summary() { echo; echo "$PASSED passed, $FAILED failed"; [ "$FAILED" -eq 0 ]; }

export -f has_all has_none ensure_listeners lab_dns real_dns m msh sw swuser write_scope ok bad expect expect_eq expect_same expect_clean heard captured captured_lines snapshot leftover_processes machine_mac
export MACHINE WORK BIN IN4 OUT4 IN6 OUT6
