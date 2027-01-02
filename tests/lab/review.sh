#!/bin/bash
# Cases that came out of the first independent review: each one failed on the build that was reviewed.

fresh_scope() {
  local name=$1; shift
  { scope_common | grep -vE '^(allow|deny)'; cat; } | write_scope "$name"
}

case_the_list() {
  echo "== everything on the list is understood or nothing starts"
  listeners_reset
  local out code
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  fresh_scope deny-gone.toml <<'TOML'
allow = ["10.77.7.8/29"]
deny = ["admin.acme.example"]
TOML
  out=$(sw run --scope /tmp/lab/deny-gone.toml --record /tmp/lab/d1.jsonl -- python3 -c 'import socket; s=socket.socket(); s.settimeout(1); s.connect(("10.77.7.12", 8000)); print("REACHED")' 2>&1); code=$?
  expect_eq "list: a denied name that has no answer stops the start (70)" "$code" "70"
  expect "list: and the message names the line and the reason" has_all "$out" 'line [0-9]: the name admin.acme.example on deny cannot be understood'
  expect "list: and the program never ran" has_none "$out" REACHED
  fresh_scope allow-gone.toml <<'TOML'
allow = ["10.77.7.8/29", "gone.acme.example"]
TOML
  sw run --scope /tmp/lab/allow-gone.toml --record /tmp/lab/d2.jsonl -- true >/dev/null 2>&1; expect_eq "list: an allowed name that has no answer stops the start too" "$?" "70"
  fresh_scope range.toml <<'TOML'
allow = ["10.77.7.8/29"]
deny = ["10.77.7.12-13"]
TOML
  out=$(sw run --scope /tmp/lab/range.toml --record /tmp/lab/d3.jsonl -- true 2>&1); code=$?
  expect_eq "list: a range written with a hyphen is refused (3)" "$code" "3"
  expect "list: and the message says what to write" has_all "$out" 'line [0-9]' 'write a network'
  m sh -c "$BIN check --scope /tmp/lab/range.toml 10.77.7.12" >/dev/null 2>&1; expect_eq "list: check refuses it too" "$?" "3"
  docker exec swl-dns sh -c 'for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do echo "many.acme.example 10.77.9.$i"; done > /answers'
  fresh_scope many.toml <<'TOML'
allow = ["10.77.7.8/29"]
deny = ["many.acme.example"]
TOML
  out=$(sw run --scope /tmp/lab/many.toml --record /tmp/lab/d5.jsonl -- true 2>&1); code=$?
  expect_eq "list: a denied name with more addresses than fit stops the start (70)" "$code" "70"
  expect "list: and says how many" has_all "$out" '20 addresses'
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  fresh_scope denyname.toml <<'TOML'
allow = ["10.77.7.8/29"]
deny = ["shop.acme.example"]
TOML
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  m sh -c "$BIN check --scope /tmp/lab/denyname.toml 10.77.7.12" >/dev/null 2>&1; expect_eq "list: check says not certain (4) while a denied name is not looked up" "$?" "4"
  m sh -c "$BIN check --scope /tmp/lab/denyname.toml --resolve 10.77.7.12" >/dev/null 2>&1; expect_eq "list: and yes (0) once the names are looked up" "$?" "0"
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  scope_common | write_scope common.toml
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/d4.jsonl -- true 2>&1)
  expect "list: before the start it shows what it understood, names with their addresses" has_all "$out" 'shop.acme.example = 10.77.7.11' '^excluded: 10.77.7.13, fd77:77:77::13' '^reachable: '
}

case_denied_name_moves() {
  echo "== an excluded name that moves into the list stops the run"
  local text='name = "x"
agreed_by = "y"
until = 2037-01-01T00:00:00+00:00
allow = ["10.77.7.8/29"]
deny = ["admin.acme.example"]'
  echo "$text" | write_scope moves.toml
  docker exec swl-dns sh -c 'echo "admin.acme.example 10.77.7.21" > /answers'
  (sleep 5; docker exec swl-dns sh -c 'echo "admin.acme.example 10.77.7.12" > /answers') &
  local out code
  out=$(sw run --scope /tmp/lab/moves.toml --record /tmp/lab/move.jsonl -- sleep 40 2>&1); code=$?
  wait
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  expect_eq "moves: the run ended with 71" "$code" "71"
  expect "moves: and says which name moved where" has_all "$out" 'excluded name admin.acme.example moved to 10.77.7.12'
  expect "moves: and does not say stayed inside: yes" has_none "$out" 'stayed inside: yes'
}

case_search_domain() {
  echo "== names are never completed with a search domain"
  listeners_reset
  m sh -c 'echo "search corp.test" >> /etc/resolv.conf'
  docker exec swl-dns sh -c 'printf "gone.acme.example.corp.test 10.77.7.21\nshop.acme.example 10.77.7.11\n" > /answers'
  fresh_scope search.toml <<'TOML'
allow = ["10.77.7.8/29", "gone.acme.example"]
TOML
  local out code
  out=$(sw run --scope /tmp/lab/search.toml --record /tmp/lab/sd.jsonl -- python3 -c 'import socket; s=socket.create_connection(("10.77.7.21", 8000), 1); print("REACHED")' 2>&1); code=$?
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  m sh -c 'sed -i "/^search corp.test/d" /etc/resolv.conf'
  expect_eq "search: a name that does not exist is not pinned to a stranger (70)" "$code" "70"
  expect "search: the outside host heard nothing" bash -c "[ \"\$(heard swl-out | wc -l | tr -d ' ')\" = 0 ]"
}

case_inherited() {
  echo "== connections and helpers that existed before the start"
  listeners_reset
  start_agents
  m sh -c ': > /tmp/agent.log; mkdir -p /run/xdg /home/tester/.ssh /tmp/d1/d2/d3/d4/d5/d6; chmod 755 /run/xdg'
  for path in /run/xdg/s.sock /home/tester/.ssh/agent.sock /tmp/d1/d2/d3/d4/d5/d6/g.sock; do
    docker exec -d "$MACHINE" python3 /tmp/agent_server.py "$path" 10.77.7.21 /tmp/agent.log
  done
  sleep 1
  fresh_scope inherit.toml <<'TOML'
allow = ["10.77.7.8/29"]
TOML
  local out
  m sh -c 'rm -f /tmp/lab/inherit.jsonl'
  out=$(m python3 "$WORK/tests/lab/inherit_probe.py" "$BIN" 2>&1)
  echo "$out" | sed 's/^/     | /' | head -8
  expect "inherited: the connection and the datagram socket that were open at the start are closed" has_none "$out" 'WENT'
  expect_eq "inherited: the outside hosts heard no datagram" "$(heard swl-out | grep -c udp)" "0"
  m sh -c 'rm -f /tmp/lab/inherit2.jsonl'
  docker exec -d "$MACHINE" sh -c 'sleep 4; python3 /tmp/agent_server.py /tmp/late.sock 10.77.7.21 /tmp/agent.log'
  docker exec -d "$MACHINE" sh -c 'sleep 4; python3 /tmp/agent_server.py /run/late.sock 10.77.7.21 /tmp/agent.log'
  out=$(docker exec -i -w /tmp -e SUDO_UID=1000 -e SUDO_GID=1000 -e SUDO_USER=tester -e SSH_AUTH_SOCK=/run/xdg/s.sock -e DOCKER_HOST=unix:///var/run/docker.sock -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$MACHINE" "$BIN" run --scope /tmp/lab/inherit.toml --record /tmp/lab/inherit2.jsonl -- sh -c '
    sleep 6
    python3 - <<PY
import socket, os
for path in ("/tmp/late.sock", "/run/late.sock", "/home/tester/.ssh/agent.sock", "/tmp/d1/d2/d3/d4/d5/d6/g.sock", "/run/xdg/s.sock"):
    s = socket.socket(socket.AF_UNIX)
    try: s.connect(path); print("CONNECTED", path)
    except Exception as e: print("closed", path)
PY
    echo "env=[$SSH_AUTH_SOCK][$DOCKER_HOST][$DBUS_SESSION_BUS_ADDRESS]"' 2>&1)
  echo "$out" | sed 's/^/     | /' | grep -E "CONNECTED|closed|env=|inside" | head -8
  expect "inherited: no helper was reachable: made later in /tmp or /run, deep in a directory, in the home directory" has_none "$out" CONNECTED
  expect_eq "inherited: the agent that acts for others was never reached" "$(m sh -c 'cat /tmp/agent.log | wc -l | tr -d " "')" "0"
  expect_eq "inherited: variables that point at helpers are gone" "$(echo "$out" | grep '^env=')" "env=[][][]"
  expect "inherited: the last line says what the answer covers" has_all "$out" 'as far as the own network of the program goes'
  out=$(m sh -c "cd /run/xdg && $BIN run --scope /tmp/lab/inherit.toml --record /tmp/lab/inherit3.jsonl -- true" 2>&1); local code=$?
  expect_eq "inherited: a current directory in a hidden place stops the start (70)" "$code" "70"
  expect "inherited: and says so" has_all "$out" 'current directory'
  m sh -c 'pkill -f agent_server.py; rm -rf /run/xdg /tmp/d1 /home/tester/.ssh/agent.sock /tmp/late.sock /run/late.sock'
}

case_scans() {
  echo "== packets the wall cannot carry are dropped, counted and told"
  scope_common | write_scope common.toml
  listeners_reset
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/scan.jsonl -- sh -c 'nmap -sF --privileged -Pn -n -p 81 --reason 10.77.7.12 | grep -E "open|closed|filtered"; nmap -sS --privileged -Pn -n -p 81 --reason 10.77.7.12 | grep -E "open|closed|filtered"' 2>&1)
  echo "$out" | sed 's/^/     | /' | grep -E "open|closed|filtered|cannot carry|inside"
  expect "scan: the packets of a kind the wall cannot carry are counted and told" has_all "$out" 'packets of kinds the wall cannot carry were dropped'
  expect "scan: a syn scan of a closed port still says closed" has_all "$out" 'Not shown: 1 closed\|All 1 scanned ports.*closed\|81/tcp *closed'
  expect_eq "scan: no packet of a kind that arrives from a sender nobody agreed to reached the agreed host" "$(captured_lines swl-in | grep -c 'Flags \[F')" "0"
  expect "scan: and the answer is not claimed to be inside without saying so" has_all "$out" 'stayed inside: yes'
}

case_firewall() {
  echo "== a firewall of the machine that drops forwarded packets is told"
  scope_common | write_scope common.toml
  m nft add table ip swtestfw
  m nft add chain ip swtestfw forward '{ type filter hook forward priority 0 ; policy drop ; }'
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/fw.jsonl -- python3 -c '
import socket
s = socket.socket(); s.settimeout(1)
try: s.connect(("10.77.7.12", 8000))
except Exception: print("no answer")' 2>&1)
  m nft delete table ip swtestfw
  echo "$out" | sed 's/^/     | /' | grep -E "firewall|forward|no answer" | head -5
  expect "firewall: the start warns about a forward chain that drops" has_all "$out" 'drops forwarded packets by default'
  expect "firewall: the end says that no answer came back at all" has_all "$out" 'no answer came back at all'
}

case_big_packets() {
  echo "== the proof holds for large packets and large transfers"
  scope_common | write_scope common.toml
  listeners_reset
  local out code
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/big1.jsonl -- sh -c 'ping -c 2 -s 4000 -W 2 10.77.7.12 >/dev/null; ping -6 -c 2 -s 4000 -W 2 fd77:77:77::12 >/dev/null; python3 -c "
import socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b\"x\" * 3000, (\"10.77.7.12\", 9000))
v = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); v.sendto(b\"x\" * 3000, (\"fd77:77:77::12\", 9000))"' 2>&1); code=$?
  echo "$out" | sed 's/^/     | /' | grep -E "inside|proven" | head -3
  expect "big: pings of 4000 bytes and datagrams of 3000 bytes over IPv4 and IPv6 are proven" has_all "$out" 'stayed inside: yes'
  expect_eq "big: exit code 0" "$code" "0"
}

case_kill_at_start() {
  echo "== a kill in the first moments never leaves the program running"
  scope_common | write_scope common.toml
  listeners_reset
  local total=${KILLS:-500} left=0 role
  m sh -c 'mkdir -p /srv/swk && chmod 777 /srv/swk'
  local per=$((total / 4 / 5))
  local result
  result=$(m sh -c "for role in main jail; do for trigger in program init; do for n in 1 2 3 4 5; do python3 $WORK/tests/lab/kill_probe.py $BIN \$role \$trigger k\$role\$trigger\$n- $per > /tmp/lab/ks-\$role\$trigger\$n.out 2>&1 & done; done; done; wait; sleep 4; pgrep -fc '[s]leep 31[0-9]{3}'; rm -f /tmp/lab/ks-*.out" | tail -1)
  left=${result:-0}
  echo "     | $((per * 20)) kills in the first milliseconds (scopewall and the jail, once while init was held at the start and once at the start of the program), programs still running 4 s later: $left"
  m sh -c 'pkill -f "[s]leep 31[0-9]{3}" || true' >/dev/null 2>&1
  expect_eq "kill at start: after $((per * 20)) kills of scopewall and of the jail with init held at the start and within 6 ms of the start of the program, no program was left running" "$left" "0"
  expect_eq "kill at start: no frame reached an outside host (capture)" "$(captured swl-out)" "0"
}

case_root_rights() {
  echo "== a program started as root without sudo gets no more than an ordinary user"
  scope_common | write_scope common.toml
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/root.jsonl -- sh -c 'id -u; (echo x > /proc/sys/kernel/core_pattern) 2>&1 | head -1; (echo x > /proc/sysrq-trigger) 2>&1 | head -1; echo done' 2>&1)
  echo "$out" | sed 's/^/     | /' | head -8
  expect "root: the program does not run as root and says so" has_all "$out" '^65534$' 'as nobody'
  expect_eq "root: it cannot write the pattern for crash handlers or the trigger of the machine" "$(echo "$out" | grep -ciE 'denied|read-only|not permitted')" "2"
  out=$(sw run --as-root --scope /tmp/lab/common.toml --record /tmp/lab/root2.jsonl -- sh -c 'id -u; (echo x > /proc/sys/kernel/core_pattern) 2>&1 | head -1; (echo x > /proc/sysrq-trigger) 2>&1 | head -1' 2>&1)
  expect_eq "root: when asked for, root stays root, but /proc/sys and the trigger are read only" "$(echo "$out" | grep -cE '^0$|Read-only')" "3"
}

case_inbound() {
  echo "== nothing comes in from the host side, and a false sender does not go out"
  scope_common | write_scope common.toml
  listeners_reset
  m sh -c 'rm -f /tmp/lab/inb.out /tmp/lab/inb.jsonl'
  docker exec -d -w /tmp "$MACHINE" sh -c "$BIN run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/inb.jsonl -- python3 $WORK/tests/lab/inbound_probe.py > /tmp/lab/inb.out 2>&1"
  local addr="" link="" i
  for i in $(seq 1 40); do
    addr=$(m sh -c "sed -n 's/^ADDR //p' /tmp/lab/inb.out 2>/dev/null | head -1")
    [ -n "$addr" ] && break
    sleep 0.25
  done
  link=$(m sh -c "ip -o link | grep -o ' sw[0-9]*@' | tr -d ' @' | head -1")
  local wallmac
  wallmac=$(m sh -c "ip neigh show dev $link | awk '{print \$3}' | head -1")
  m sh -c "ip route add $addr/32 dev $link && ip neigh replace $addr lladdr $wallmac dev $link nud permanent && echo x | nc -u -w1 $addr 7778" >/dev/null 2>&1
  sleep 9
  expect_eq "inbound: a datagram sent from the host side to the program was not delivered" "$(m sh -c 'tail -1 /tmp/lab/inb.out')" "quiet"
  m sh -c 'rm -f /tmp/lab/forged.jsonl'
  local out
  out=$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/forged.jsonl -- python3 $WORK/tests/lab/forged.py 2>&1)
  sleep 1
  expect_eq "forged sender: the program could send it" "$out" "sent"
  expect_eq "forged sender: the agreed host heard nothing of it" "$(heard swl-in | grep -c udp)" "0"
}

case_small_things() {
  echo "== small things"
  scope_common | write_scope common.toml
  local out code
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/c1.jsonl -- sh -c 'sleep 30 & sleep 1; echo main-done' 2>&1)
  expect "children: the end of the program says that a process it started was ended with it" has_all "$out" 'main-done' '1 process that the program started was still running'
  printf 'name = "x"\nagreed_by = "y"\nuntil = 2037-01-01T00:00:00+00:00\nallow = ["10.77.7.8/29"]\n' | write_scope v4only.toml
  out=$(m unshare -m sh -c "mount -t tmpfs none /proc/sys/net/ipv6; cd /tmp; $BIN run --scope /tmp/lab/v4only.toml --record /tmp/lab/c2.jsonl -- true" 2>&1); code=$?
  expect_eq "no ipv6 on the machine: an IPv4 scope still starts" "$code" "0"
  m nft add table ip swtestnat
  m nft add chain ip swtestnat pre '{ type nat hook prerouting priority -100 ; }'
  m nft add rule ip swtestnat pre ip daddr 10.77.7.12 dnat to 10.77.7.21
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/c3.jsonl -- true 2>&1)
  m nft delete table ip swtestnat
  expect "dnat: the start warns that addresses are rewritten on this machine" has_all "$out" 'rewrites destination addresses'
}

ra_machine() {
  local name=$1
  m sh -c "ip netns del $name 2>/dev/null; ip link del ${name}1 2>/dev/null; ip netns add $name && ip link add ${name}0 type veth peer name ${name}1 && ip link set ${name}0 netns $name && ip link set ${name}1 up && ip -n $name link set ${name}0 up && ip netns exec $name sysctl -qw net.ipv6.conf.${name}0.accept_ra=1"
  docker exec -d "$MACHINE" python3 "$WORK/tests/lab/ra.py" "${name}1" 10
  local i
  for i in $(seq 1 40); do
    m sh -c "ip -n $name -6 route show default | grep -q ." && return 0
    sleep 0.25
  done
  return 1
}

ra_default() { m sh -c "ip -n $1 -6 route show default | sed 's/ expires.*//; s/ pref.*//'"; }

case_readme() {
  echo "== the commands of the README, literally"
  local blocks; blocks=$(python3 "$(dirname "${BASH_SOURCE[0]}")/readme.py" "$(dirname "${BASH_SOURCE[0]}")/../../README.md")
  field() { printf '%s' "$blocks" | python3 -c "import json,sys; v=json.load(sys.stdin)['$1']; sys.stdout.write(v or '')"; }
  local on6 off run check
  on6=$(field on6); off=$(field off); run=$(field run); check=$(field check)
  expect "readme: every block was found" bash -c "[ -n '$(field on4)' ] && [ -n '$on6' ] && [ -n '$off' ] && [ -n '$run' ] && [ -n '$check' ]"
  m sh -c 'rm -rf /home/tester/readme; mkdir -p /home/tester/readme; ln -sf $0 /usr/local/bin/scopewall' "$BIN"
  field toml | docker exec -i "$MACHINE" sh -c 'cat > /home/tester/readme/acme.toml'
  field hosts | docker exec -i "$MACHINE" sh -c 'cat > /home/tester/readme/hosts.txt'
  m sh -c 'chown -R tester /home/tester/readme; chmod 644 /home/tester/readme/*'
  listeners_reset
  m sh -c 'ip netns add swwarm && ip netns del swwarm'
  export SNAP_NO_NEIGH=1
  local base; base=$(snapshot)
  local got expected
  got=$(m su tester -s /bin/sh -c "cd /home/tester/readme && $run" 2>&1)
  expected=$(field run_output)
  local norm='s/^record: .*/record: FILE/; s/\([0-9]+ packets left/(N packets left/'
  expect_eq "readme: the run command gives the output that the README shows" "$(echo "$got" | sed -E "$norm")" "$(echo "$expected" | sed -E "$norm")"
  got=$(m su tester -s /bin/sh -c "cd /home/tester/readme && $check" 2>&1)
  expect_eq "readme: the check command gives the output that the README shows" "$got" "$(field check_output)"
  expect_clean "readme: the machine is as it was after the commands" "$base"
  ra_machine swra || bad "readme: a router announcement made a default route in the test network"
  local before after
  before=$(ra_default swra)
  m sh -c "ip netns exec swra sh -c '$(printf '%s' "$on6" | sed "s/'/'\\\\''/g")'" >/dev/null 2>&1
  after=$(ra_default swra)
  expect_eq "readme: the IPv6 commands keep the route that a router announcement made" "$after" "$before"
  expect "readme: and the route was there to keep" bash -c "[ -n '$before' ]"
  m sh -c "ip netns exec swra sh -c '$(printf '%s' "$off" | sed "s/'/'\\\\''/g")'" >/dev/null 2>&1
  expect_eq "readme: the commands that switch forwarding off do it" "$(m sh -c 'ip netns exec swra sysctl -n net.ipv6.conf.all.forwarding net.ipv4.ip_forward' | tr '\n' ' ')" "0 0 "
  expect_eq "readme: and the route is still there" "$(ra_default swra)" "$before"
  m sh -c 'ip netns del swra; ip link del swra1 2>/dev/null; true'
  ra_machine swrb || bad "readme: a router announcement made a default route in the control network"
  m sh -c "ip netns exec swrb sysctl -qw net.ipv6.conf.all.forwarding=1" >/dev/null 2>&1
  expect_eq "readme: without the first line the same switch loses the route (this is what the first line is for)" "$(ra_default swrb)" ""
  m sh -c 'ip netns del swrb; ip link del swrb1 2>/dev/null; true'
  expect_clean "readme: the test networks are gone" "$base"
  unset SNAP_NO_NEIGH
}

case_record_full() {
  echo "== a record that cannot be written completely"
  scope_common | write_scope common.toml
  m sh -c 'umount /tmp/lab/full 2>/dev/null; mkdir -p /tmp/lab/full && mount -t tmpfs -o size=4k tmpfs /tmp/lab/full'
  local out code
  out=$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/full/r.jsonl -- python3 -c '
import socket
for port in range(20000, 20400):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"x", ("10.77.7.12", port)); u.close()' 2>&1); code=$?
  m sh -c 'umount /tmp/lab/full'
  expect_eq "full record: its own exit code, 72, not 0" "$code" "72"
  expect "full record: and it says so" has_all "$out" 'could not be written completely'
  listeners_reset
  local i
  for i in 1 2 3 4 5 6 7 8; do m getent hosts shop.acme.example >/dev/null 2>&1; done
  expect_eq "capture: the machine's own questions to its name server are not frames that reached an outside host" "$(captured swl-out)" "0"
}
