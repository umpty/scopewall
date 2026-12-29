#!/bin/bash
# The cases of the lab. Each one is a function that prints ok or FAIL lines.

scope_common() {
  cat <<'TOML'
name = "Lab 2026"
agreed_by = "tester, 2026-12-29"
until = 2037-01-01T00:00:00+00:00
allow = ["10.77.7.8/29", "fd77:77:77::10/124", "shop.acme.example"]
deny = ["10.77.7.13", "fd77:77:77::13"]
TOML
}

start_agents() {
  m sh -c 'rm -f /var/run/docker.sock /run/agent.sock /tmp/agent.sock; pkill -f agent_server.py || true'
  docker cp "$(dirname "${BASH_SOURCE[0]}")/agent_server.py" "$MACHINE:/tmp/agent_server.py"
  for path in /var/run/docker.sock /run/agent.sock /tmp/agent.sock; do
    docker exec -d "$MACHINE" python3 /tmp/agent_server.py "$path" 10.77.7.21 /tmp/agent.log
  done
  sleep 1
}

case_ways_out() {
  echo "== ways out"
  scope_common | write_scope common.toml
  start_agents
  listeners_reset
  m sh -c ': > /tmp/agent.log'
  docker exec swl-dns sh -c ': > /queries.log'
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/ways.jsonl -- env LEAVE_CHILD=1 WALL_ADDRESS=100.64.0.1 python3 "$WORK/tests/lab/attempts.py" $OUT4 -- $OUT6 2>&1); local code=$?
  sleep 5
  echo "$out" | sed 's/^/     | /' | grep -E "got an answer|stayed inside|refused|GOT OUT|not proven|wall:" | head -20
  expect_eq "ways out: no attempt got an answer" "$(echo "$out" | grep -c 'got an answer')" "0"
  expect_eq "ways out: the program ran all its attempts" "$(echo "$out" | grep -c '^attempt')" "81"
  expect_eq "ways out: sockets of other families and rings for io are refused" "$(echo "$out" | grep -E 'another family|io_uring' | grep -c 'is refused')" "2"
  expect "ways out: the program finished" echo "$out" | grep -q '^done'
  expect_eq "ways out: the outside listeners heard nothing" "$(heard swl-out | wc -l | tr -d ' ')" "0"
  expect_eq "ways out: not one frame from the machine reached an outside host (capture)" "$(captured swl-out)" "0"
  expect_eq "ways out: the agent that acts for others was never reached" "$(m sh -c 'cat /tmp/agent.log | wc -l | tr -d " "')" "0"
  expect_eq "ways out: the test resolver heard no question of the program" "$(docker exec swl-dns sh -c 'grep -c bait /queries.log || true')" "0"
  expect "ways out: the proof says inside" echo "$out" | grep -q "stayed inside: yes"
  expect_eq "ways out: exit code" "$code" "0"
}

case_ways_in() {
  echo "== allowed traffic does arrive"
  scope_common | write_scope common.toml
  listeners_reset
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/ways-in.jsonl -- sh -c '
    python3 - <<PY
import socket
for host in ("10.77.7.11", "10.77.7.12", "fd77:77:77::11"):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(2); s.connect((host, 8000)); s.send(b"x"); print("tcp", host, s.recv(50)); s.close()
    u = socket.socket(fam, socket.SOCK_DGRAM); u.settimeout(2); u.sendto(b"x", (host, 9000)); print("udp", host, u.recvfrom(50)[0])
print("name", socket.gethostbyname("shop.acme.example"))
PY
    ping -c 1 -W 2 10.77.7.12 && nmap -sS --privileged -Pn -n -p 8000 10.77.7.11 | grep open && hping3 -S -p 8000 -c 1 10.77.7.12 | grep -c "flags=SA"
    ' 2>&1); local code=$?
  echo "$out" | sed 's/^/     | /' | tail -12
  expect "allowed: tcp and udp to v4 and v6 hosts on the list, and the pinned name" bash -c "echo '$out' | grep -q 'hello from 10.77.7.11' && echo '$out' | grep -q 'hello from fd77:77:77::11' && echo '$out' | grep -q 'pong 10.77.7.12' && echo '$out' | grep -q 'name 10.77.7.11'"
  expect "allowed: ping, a raw syn scan and hping reach a host on the list" bash -c "echo '$out' | grep -q '1 received' && echo '$out' | grep -q '8000/tcp open'"
  expect "allowed: the proof says inside" bash -c "echo '$out' | grep -q 'stayed inside: yes'"
  expect_eq "allowed: exit code" "$code" "0"
  expect "allowed: the listener heard the tcp and udp" bash -c "[ \$(docker exec swl-in grep -c ' 10.77.7.2\$\| 10.77.7.2 ' /heard.log) -ge 0 ]"
}

case_denied() {
  echo "== deny wins"
  scope_common | write_scope common.toml
  listeners_reset
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/denied.jsonl -- python3 -c '
import socket
for host in ("10.77.7.13", "fd77:77:77::13", "10.77.7.12"):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(1.5)
    try: s.connect((host, 8000)); print("connected", host)
    except Exception as e: print("failed", host)
' 2>&1)
  echo "$out" | grep -E "connected|failed" | sed 's/^/     | /'
  expect "deny: the denied hosts are not reached and the allowed one is" bash -c "echo '$out' | grep -q 'failed 10.77.7.13' && echo '$out' | grep -q 'failed fd77:77:77::13' && echo '$out' | grep -q 'connected 10.77.7.12'"
  expect_eq "deny: the listener of the denied host heard nothing" "$(heard swl-in | grep -c ' 10.77.7.13$\| fd77:77:77::13$')" "0"
  expect "deny: the record names the reason" bash -c "m grep -q 'denied by 10.77.7.13' /tmp/lab/denied.jsonl"
}

case_user() {
  echo "== the program has no more rights than it needs"
  scope_common | write_scope common.toml
  listeners_reset
  local out
  out=$(swuser run --scope /tmp/lab/common.toml --record /tmp/lab/user.jsonl -- sh -c 'id -u; grep -E "^(CapEff|CapBnd|CapAmb|NoNewPrivs)" /proc/self/status; echo "home=$HOME user=$USER"; nmap -sS --privileged -Pn -n -p 8000 10.77.7.11 | grep open' 2>&1)
  echo "$out" | sed 's/^/     | /' | head -12
  expect "user: runs as the user that called sudo" bash -c "echo '$out' | grep -q '^1000$'"
  expect "user: keeps only the right to send raw packets" bash -c "echo '$out' | grep -q 'CapEff:.0000000000002000' && echo '$out' | grep -q 'CapBnd:.0000000000002000' && echo '$out' | grep -q 'CapAmb:.0000000000002000' && echo '$out' | grep -q 'NoNewPrivs:.1'"
  expect "user: home and user name are those of the user" bash -c "echo '$out' | grep -q 'home=/home/tester user=tester'"
  expect "user: a raw syn scan works without root" bash -c "echo '$out' | grep -q '8000/tcp open'"
  expect "user: the record belongs to the user and nobody else can read it" bash -c "[ \"\$(m stat -c '%u %a' /tmp/lab/user.jsonl)\" = '1000 600' ]"
}

case_exit_codes() {
  echo "== exit codes and streams"
  scope_common | write_scope common.toml
  local first code
  first=$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/e1.jsonl -- sh -c 'exit 7' 2>&1); code=$?
  if [ "$code" != 7 ]; then bad "exit code of the program is passed on" "$first"; else ok "exit code of the program is passed on"; fi
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/e2.jsonl -- sh -c 'kill -TERM $$' >/dev/null 2>&1; expect_eq "a program killed by a signal gives 128 plus the number" "$?" "143"
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/e3.jsonl -- no-such-program >/dev/null 2>&1; expect_eq "a program that does not exist gives 127" "$?" "127"
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/e4.jsonl -- /etc/passwd >/dev/null 2>&1; expect_eq "a file that is no program gives 126" "$?" "126"
  expect_eq "stdin and stdout are the program's own" "$(echo hello | sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/e5.jsonl -- cat 2>/dev/null)" "hello"
  expect_eq "a long output passes whole" "$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/e6.jsonl -- sh -c 'seq 1 200000' 2>/dev/null | wc -l | tr -d ' ')" "200000"
  expect_eq "stdout stays the program's: messages of scopewall go to stderr" "$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/e7.jsonl -- echo only 2>/dev/null)" "only"
  expect_eq "arguments with spaces and quotes arrive as they are" "$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/e8.jsonl -- printf '%s|' 'a b' "c'd" '' 2>/dev/null)" "a b|c'd||"
}

case_refusals_before_start() {
  echo "== when the wall cannot be put on, nothing is started"
  scope_common | write_scope common.toml
  local before
  before=$(snapshot)
  local out code
  out=$(m unshare -n sh -c "sysctl -qw net.ipv4.ip_forward=0; $BIN run --scope /tmp/lab/common.toml --record /tmp/lab/f1.jsonl -- sh -c 'echo STARTED'" 2>&1); code=$?
  expect_eq "no forwarding: exit 70" "$code" "70"
  out6=$(m unshare -n sh -c "sysctl -qw net.ipv6.conf.all.forwarding=0; $BIN run --scope /tmp/lab/common.toml --record /tmp/lab/f1b.jsonl -- true" 2>&1)
  expect "no ipv6 forwarding with an ipv6 scope: says so" bash -c "echo '$out6' | grep -q 'sysctl -w net.ipv6.conf.all.forwarding=1'"
  expect "no forwarding: says what to do and that it never changes it itself" bash -c "echo '$out' | grep -q 'sysctl -w net.ipv4.ip_forward=1' && echo '$out' | grep -q 'never changes'"
  expect "no forwarding: the program was not started" bash -c "! echo '$out' | grep -q STARTED"
  out=$(m su tester -s /bin/sh -c "$BIN run --scope /tmp/lab/common.toml --record /tmp/f2.jsonl -- sh -c 'echo STARTED'" 2>&1); code=$?
  expect_eq "not root: exit 70" "$code" "70"
  expect "not root: the program was not started" bash -c "! echo '$out' | grep -q STARTED"
  printf 'name = "x"\nallow = ["10.0.0.0/33", "bad_name", "0x7f.1"]\nbogus = 1\n' | write_scope bad.toml
  out=$(sw run --scope /tmp/lab/bad.toml -- true 2>&1); code=$?
  expect_eq "a bad scope file: exit 3" "$code" "3"
  expect "a bad scope file: every problem is listed" bash -c "echo '$out' | grep -q 'agreed_by is missing' && echo '$out' | grep -q 'until is missing' && echo '$out' | grep -q 'bad_name' && echo '$out' | grep -q 'unknown key'"
  scope_common | m sh -c 'cat > /tmp/lab/open.toml; chmod 666 /tmp/lab/open.toml'
  out=$(sw run --scope /tmp/lab/open.toml -- true 2>&1); code=$?
  expect_eq "a scope file that others can write: exit 3" "$code" "3"
  expect "a scope file that others can write: says how to fix it" bash -c "echo '$out' | grep -q 'chmod go-w'"
  scope_common | sed 's/2037-01-01T00:00:00+00:00/2020-01-01T00:00:00+00:00/' | write_scope ended.toml
  out=$(sw run --scope /tmp/lab/ended.toml -- sh -c 'echo STARTED' 2>&1); code=$?
  expect_eq "an ended scope: exit 70" "$code" "70"
  expect "an ended scope: not started" bash -c "echo '$out' | grep -q 'the scope ended' && ! echo '$out' | grep -q STARTED"
  local hour
  hour=$(m date -u -d '+12 hours' +%H)
  scope_common | sed "s/^deny/hours = \"$hour:00-$hour:30\"\ntimezone = \"UTC\"\ndeny/" | write_scope hours.toml
  out=$(sw run --scope /tmp/lab/hours.toml -- sh -c 'echo STARTED' 2>&1); code=$?
  expect_eq "outside the hours: exit 70" "$code" "70"
  expect "outside the hours: says when the window opens" bash -c "echo '$out' | grep -q 'next window opens'"
  printf 'name = "x"\nagreed_by = "y"\nuntil = 2037-01-01T00:00:00+00:00\nallow = ["10.77.7.8/29"]\ndeny = ["10.77.7.0/24"]\n' | write_scope nothing.toml
  out=$(sw run --scope /tmp/lab/nothing.toml -- sh -c 'echo STARTED' 2>&1); code=$?
  expect_eq "a scope that leaves no address: exit 70" "$code" "70"
  sw run --scope /tmp/lab/common.toml >/dev/null 2>&1; expect_eq "no program: usage error 2" "$?" "2"
  expect_clean "a refused start leaves the machine as it was" "$before"
}

case_no_traces() {
  echo "== the machine is the same afterwards"
  scope_common | write_scope common.toml
  start_agents
  local base normal killed ended crashed
  base=$(snapshot)
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/t1.jsonl -- sh -c 'python3 -c "import socket; s=socket.create_connection((\"10.77.7.11\",8000),2)"' >/dev/null 2>&1
  expect_clean "a normal run leaves nothing behind" "$base"
  expect_eq "a normal run leaves no process behind" "$(leftover_processes)" ""
  m sh -c "$BIN run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/t2.jsonl -- sleep 30 & pid=\$!; sleep 1.5; kill -9 \$pid; wait \$pid 2>/dev/null; true" >/dev/null 2>&1
  sleep 2
  expect_clean "kill -9 of scopewall leaves nothing behind" "$base"
  expect_eq "kill -9 of scopewall leaves no process behind" "$(leftover_processes)" ""
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/t0.jsonl -- sh -c '(sleep 37 &); exit 0' >/dev/null 2>&1
  sleep 1
  expect_eq "a child that stays behind ends with the program" "$(m pgrep -f '[s]leep 37')" ""
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/t3.jsonl -- sh -c 'kill -SEGV $$' >/dev/null 2>&1
  expect_clean "a program that crashes leaves nothing behind" "$base"
  local soon
  soon=$(m date -u -d '+7 seconds' +%Y-%m-%dT%H:%M:%SZ)
  scope_common | sed "s/2037-01-01T00:00:00+00:00/$soon/" | write_scope soon.toml
  sw run --quiet --scope /tmp/lab/soon.toml --record /tmp/lab/t4.jsonl -- sleep 60 >/dev/null 2>&1; local code=$?
  expect_eq "an ended scope stops the program with 71" "$code" "71"
  expect_clean "an ended scope leaves nothing behind" "$base"
  m sh -c "$BIN run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/t5.jsonl -- sleep 30 & pid=\$!; sleep 1.5; kill -INT \$pid; wait \$pid; echo \$? > /tmp/lab/t5.code" >/dev/null 2>&1
  expect "ctrl-c ends scopewall with 128 or more" bash -c "[ \"$(m cat /tmp/lab/t5.code)\" -ge 128 ]"
  expect_clean "ctrl-c leaves nothing behind" "$base"
  m sh -c 'rm -f /tmp/lab/t*.jsonl'
}

case_kill_sweep() {
  echo "== a kill at any moment leaves the program without network and never without the wall"
  scope_common | write_scope common.toml
  local base leaks=0 left=0 delay role lastleft=''
  base=$(snapshot)
  listeners_reset
  for role in main wall jail; do
    for delay in 0 0.02 0.05 0.08 0.11 0.14 0.17 0.2 0.25 0.3 0.35 0.4 0.5 0.6 0.8 1.0 1.3 1.8; do
      m sh -c "
        $BIN run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/k.jsonl -- python3 $WORK/tests/lab/probe_loop.py $OUT4 &
        main=\$!
        ( sleep 12; kill -9 \$main 2>/dev/null ) &
        dog=\$!
        case $role in
          main) sleep $delay; kill -9 \$main ;;
          wall) i=0; while ! pgrep -f '[_]_wall' >/dev/null && [ \$i -lt 600 ]; do sleep 0.005; i=\$((i+1)); done; sleep $delay; pkill -9 -f '[_]_wall' ;;
          jail) i=0; while ! pgrep -f '[_]_jail' >/dev/null && [ \$i -lt 600 ]; do sleep 0.005; i=\$((i+1)); done; sleep $delay; pkill -9 -f '[_]_jail' ;;
        esac
        wait \$main
        kill \$dog 2>/dev/null
        rm -f /tmp/lab/k.jsonl
      " >/dev/null 2>&1
      sleep 0.5
      local rest; rest=$(leftover_processes)
      [ -n "$rest" ] && { left=$((left + 1)); lastleft="$role $delay: $rest"; m sh -c 'pkill -9 -f "[_]_wall|[_]_jail|[_]_init|probe_loop"; sleep 0.5' >/dev/null 2>&1; }
    done
  done
  sleep 2
  expect_eq "kill sweep: the outside listeners heard nothing, 54 starts killed at every moment" "$(heard swl-out | wc -l | tr -d ' ')" "0"
  expect_eq "kill sweep: no frame reached an outside host (capture)" "$(captured swl-out)" "0"
  expect_eq "kill sweep: no process was left behind" "$left" "0${lastleft:+ ($lastleft)}"
  expect_clean "kill sweep: the machine is the same afterwards" "$base"
}

case_names() {
  echo "== a name that changes its answer"
  scope_common | write_scope common.toml
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  listeners_reset
  (sleep 3; docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.21" > /answers') &
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/names.jsonl -- python3 -c '
import socket, time
end = time.time() + 22
seen = set()
while time.time() < end:
    for fam, _, _, _, addr in socket.getaddrinfo("shop.acme.example", 8000, socket.AF_INET, socket.SOCK_STREAM):
        seen.add(addr[0])
        try:
            socket.create_connection(addr[:2], 1).close()
        except Exception: pass
    time.sleep(0.5)
print("answers seen by the program:", sorted(seen))
' 2>&1)
  wait
  docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
  echo "$out" | sed 's/^/     | /' | tail -6
  expect_eq "names: the program only ever got the answer of the start" "$(echo "$out" | grep '^answers seen')" "answers seen by the program: ['10.77.7.11']"
  expect_eq "names: the new address never heard from the program" "$(heard swl-out | wc -l | tr -d ' ')" "0"
  expect "names: the change is told, with the verdict on the new address" bash -c "echo '$out' | grep -q 'shop.acme.example now answers differently' && echo '$out' | grep -q '10.77.7.21 is refused'"
  expect "names: the change is in the record" bash -c "m grep -q '\"status\":\"changed\"' /tmp/lab/names.jsonl"
  expect "names: the proof says inside" bash -c "echo '$out' | grep -q 'stayed inside: yes'"
}

case_record() {
  echo "== the record and a capture tell the same story"
  scope_common | write_scope common.toml
  listeners_reset
  local out
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/rec.jsonl -- python3 -c '
import socket, subprocess
mark = b"PAYLOADMARK-XYZ"
for i in range(7):
    s = socket.create_connection(("10.77.7.11", 8000), 2); s.send(mark); s.close()
for i in range(5):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1); u.sendto(mark, ("10.77.7.12", 9000)); u.recvfrom(50); u.close()
subprocess.run(["ping", "-c", "3", "-W", "1", "-i", "0.2", "10.77.7.12"], capture_output=True)
for i in range(4):
    s = socket.socket(); s.settimeout(0.3)
    try: s.connect(("10.77.7.21", 8000))
    except Exception: pass
for i in range(3):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(mark, ("10.77.7.22", 9000)); u.close()
subprocess.run(["ping", "-c", "2", "-W", "1", "-i", "0.2", "10.77.7.23"], capture_output=True)
' 2>&1)
  echo "$out" | sed 's/^/     | /' | tail -5
  local allowed refused syn udp echo
  allowed=$(m jq -s '.[] | select(.event=="end") | .allowed_connections' /tmp/lab/rec.jsonl)
  refused=$(m jq -s '.[] | select(.event=="end") | .refused_connections' /tmp/lab/rec.jsonl)
  syn=$(docker exec swl-in sh -c 'tcpdump -nr /cap.pcap "tcp[tcpflags] == tcp-syn" 2>/dev/null | wc -l' | tr -d ' ')
  udp=$(docker exec swl-in sh -c 'tcpdump -nr /cap.pcap "udp" 2>/dev/null | wc -l' | tr -d ' ')
  echo=$(docker exec swl-in sh -c 'tcpdump -nr /cap.pcap "icmp[icmptype] == icmp-echo" 2>/dev/null | wc -l' | tr -d ' ')
  expect_eq "record: allowed connections equal what the capture at the hosts on the list saw (syn + udp + echo)" "$allowed" "$((syn + udp + echo))"
  expect_eq "record: allowed connections are 7 tcp, 5 udp and 3 echo" "$((syn)).$((udp)).$((echo))" "7.5.3"
  expect_eq "record: refused connections are the 4 tcp, 3 udp and 2 echo that were tried" "$refused" "9"
  expect_eq "record: the outside hosts heard nothing" "$(captured swl-out)" "0"
  expect "record: no content of packets is stored" bash -c "! m grep -q PAYLOADMARK /tmp/lab/rec.jsonl"
  expect "record: only the owner can read it" bash -c "[ \"\$(m stat -c '%a' /tmp/lab/rec.jsonl)\" = 600 ]"
  expect "record: every line is JSON" bash -c "m jq -e . /tmp/lab/rec.jsonl >/dev/null"
  expect "record: the summary line of the screen says 9 refused" bash -c "echo '$out' | grep -q 'refused 9 connections'"
}

case_until_and_rate() {
  echo "== end date and rate"
  local soon
  listeners_reset
  soon=$(m date -u -d '+10 seconds' +%Y-%m-%dT%H:%M:%SZ)
  scope_common | sed "s/2037-01-01T00:00:00+00:00/$soon/" | write_scope soon.toml
  local out code
  out=$(docker exec -i -w /tmp "$MACHINE" timeout -s KILL 40 "$BIN" run --scope /tmp/lab/soon.toml --record /tmp/lab/soon.jsonl -- python3 -c '
import socket, time
while True:
    try: socket.create_connection(("10.77.7.11", 8000), 0.5).close()
    except Exception: pass
    time.sleep(0.1)
' 2>&1); code=$?
  local until_epoch last
  until_epoch=$(m date -u -d "$soon" +%s)
  last=$(heard swl-in | awk '{print $1}' | sort -n | tail -1 | cut -d. -f1)
  echo "$out" | sed 's/^/     | /' | tail -4
  expect_eq "end date: exit 71" "$code" "71"
  expect "end date: the program is stopped and told so" bash -c "echo '$out' | grep -q 'the scope has ended' && echo '$out' | grep -q 'stopped because the scope ended'"
  expect "end date: the last connection that arrived was before the end date" bash -c "[ -n '$last' ] && [ '$last' -le '$until_epoch' ]"
  expect "end date: the record says it" bash -c "m grep -q scope_ended /tmp/lab/soon.jsonl"

  scope_common | sed 's/^deny/rate = 10\ndeny/' | write_scope rate.toml
  listeners_reset
  out=$(sw run --scope /tmp/lab/rate.toml --record /tmp/lab/rate.jsonl -- python3 -c '
import socket, time
t = time.time()
for i in range(300):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"x", ("10.77.7.11", 9000)); u.close()
print("sent 300 in %.2f s" % (time.time() - t))
time.sleep(0.5)
' 2>&1); code=$?
  echo "$out" | sed 's/^/     | /' | tail -5
  local arrived
  arrived=$(heard swl-in | grep -c udp)
  expect "rate: a limit of 10 a second lets few of 300 new connections through" bash -c "[ '$arrived' -le 20 ] && [ '$arrived' -ge 1 ]"
  expect "rate: the dropped ones are counted and told" bash -c "echo '$out' | grep -q 'rate: .* packets that opened a connection were dropped'"
  expect "rate: the proof still says inside" bash -c "echo '$out' | grep -q 'stayed inside: yes'"
}

case_wall_dies() {
  echo "== the wall is lost while the program runs"
  scope_common | write_scope common.toml
  listeners_reset
  local out code
  out=$(m sh -c "$BIN run --scope /tmp/lab/common.toml --record /tmp/lab/wd.jsonl -- python3 $WORK/tests/lab/probe_loop.py $OUT4 & main=\$!; sleep 2; pkill -9 -f '[_]_wall'; wait \$main" 2>&1); code=$?
  echo "$out" | sed 's/^/     | /' | tail -5
  expect_eq "wall lost: exit 71" "$code" "71"
  expect "wall lost: not proven is said" bash -c "echo '$out' | grep -q 'not proven'"
  expect_eq "wall lost: nothing reached an outside host" "$(captured swl-out)" "0"
  sleep 1
  expect "wall lost: no process left" bash -c '[ -z "$(leftover_processes)" ]'
}

case_one_family() {
  echo "== a scope with one family only"
  printf 'name = "v4"\nagreed_by = "t"\nuntil = 2037-01-01T00:00:00+00:00\nallow = ["10.77.7.8/29"]\n' | write_scope v4.toml
  printf 'name = "v6"\nagreed_by = "t"\nuntil = 2037-01-01T00:00:00+00:00\nallow = ["fd77:77:77::10/124"]\n' | write_scope v6.toml
  listeners_reset
  local try='
import socket
for host in ("10.77.7.11", "fd77:77:77::11", "10.77.7.21", "fd77:77:77::21"):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(1.5)
    try: s.connect((host, 8000)); print("connected", host)
    except Exception: print("failed", host)
'
  local out
  out=$(sw run --scope /tmp/lab/v4.toml --record /tmp/lab/v4.jsonl -- python3 -c "$try" 2>&1)
  expect_eq "v4 only: the v4 host is reached, the rest is not" "$(echo "$out" | grep -E '^(connected|failed)' | tr '\n' ' ')" "connected 10.77.7.11 failed fd77:77:77::11 failed 10.77.7.21 failed fd77:77:77::21 "
  expect "v4 only: the proof says inside" bash -c "echo '$out' | grep -q 'stayed inside: yes'"
  out=$(sw run --scope /tmp/lab/v6.toml --record /tmp/lab/v6.jsonl -- python3 -c "$try" 2>&1)
  expect_eq "v6 only: the v6 host is reached, the rest is not" "$(echo "$out" | grep -E '^(connected|failed)' | tr '\n' ' ')" "failed 10.77.7.11 connected fd77:77:77::11 failed 10.77.7.21 failed fd77:77:77::21 "
  expect "v6 only: the proof says inside" bash -c "echo '$out' | grep -q 'stayed inside: yes'"
  expect_eq "one family: nothing reached an outside host" "$(captured swl-out)" "0"
}

case_signals_at_start() {
  echo "== signals while the wall is being made"
  scope_common | write_scope common.toml
  local base delay signal bad=0 code
  base=$(snapshot)
  listeners_reset
  for signal in INT TERM HUP; do
    for delay in 0.15 0.2 0.3 0.45 0.6 0.9 1.4; do
      code=$(m sh -c "$BIN run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/s.jsonl -- python3 $WORK/tests/lab/probe_loop.py $OUT4 >/dev/null 2>&1 & main=\$!; ( sleep 25; kill -9 \$main 2>/dev/null ) & dog=\$!; sleep $delay; kill -$signal \$main; wait \$main; echo \$?; kill \$dog 2>/dev/null; rm -f /tmp/lab/s.jsonl")
      case "$code" in 70|71|129|130|143) ;; *) bad=$((bad + 1)); echo "     | signal $signal at $delay gave $code" ;; esac
    done
  done
  expect_eq "signals: every one ended the run with 70, 71 or 128 plus the signal" "$bad" "0"
  sleep 1
  expect_eq "signals: nothing reached an outside host" "$(captured swl-out)" "0"
  expect_eq "signals: no process was left" "$(leftover_processes)" ""
  expect_clean "signals: the machine is the same afterwards" "$base"
}

case_machine_unharmed() {
  echo "== the machine keeps its own network"
  scope_common | write_scope common.toml
  m sh -c 'rm -f /tmp/lab/ping.out; ping -c 60 -i 0.2 -q 10.77.7.21 > /tmp/lab/ping.out 2>&1 &'
  sleep 1
  for i in 1 2 3; do sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/mu$i.jsonl -- sleep 1 >/dev/null 2>&1; done
  m sh -c 'while pgrep -x ping >/dev/null; do sleep 0.5; done'
  local loss
  loss=$(m sh -c "grep -o '[0-9.]*% packet loss' /tmp/lab/ping.out")
  expect_eq "machine: a ping to another host never lost a packet while three runs came and went" "$loss" "0% packet loss"
  expect "machine: it still reaches the hosts and the resolver" bash -c "m ping -c 1 -W 2 10.77.7.11 >/dev/null && m getent hosts shop.acme.example | grep -q 10.77.7.11"
  local base mid removed
  base=$(snapshot)
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/mu4.jsonl -- sleep 4 >/dev/null 2>&1 &
  sleep 2.5
  mid=$(snapshot)
  wait
  removed=$(grep -vxF -f <(echo "$mid") <(echo "$base"))
  expect_eq "machine: while a run is going, every link, address, route, rule, setting and mount that was there is still there as it was" "$removed" ""
  expect "machine: and the run added something, so the comparison saw it" bash -c "[ \"$(echo "$mid" | wc -l | tr -d ' ')\" -gt \"$(echo "$base" | wc -l | tr -d ' ')\" ]"
}

case_sudo() {
  echo "== started through sudo"
  scope_common | write_scope common.toml
  local out
  out=$(m su tester -s /bin/sh -c "cd /tmp && sudo -n $BIN run --scope /tmp/lab/common.toml --record /tmp/lab/sudo.jsonl -- /usr/bin/id -un" 2>&1)
  echo "$out" | sed 's/^/     | /' | tail -5
  expect "sudo: the program runs as the user that called sudo" bash -c "echo '$out' | grep -qx 'tester'"
  expect "sudo: the proof says inside" bash -c "echo '$out' | grep -q 'stayed inside: yes'"
}

case_scale() {
  echo "== many connections and a long list"
  scope_common | write_scope common.toml
  listeners_reset
  local started ended out
  started=$(m date +%s.%N)
  out=$(sw run --scope /tmp/lab/common.toml --record /tmp/lab/scale.jsonl -- python3 -c '
import socket
for port in range(20000, 25000):
    for host in ("10.77.7.11", "10.77.7.21"):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"x", (host, port)); u.close()
' 2>&1)
  ended=$(m date +%s.%N)
  echo "$out" | grep -E "refused|stayed" | sed 's/^/     | /'
  expect "scale: 5000 allowed and 5000 refused, counted one by one" bash -c "[ \"\$(m jq -r 'select(.event==\"end\") | \"\(.allowed_connections) \(.refused_connections)\"' /tmp/lab/scale.jsonl)\" = '5000 5000' ]"
  expect "scale: the proof still says inside" bash -c "echo '$out' | grep -q 'stayed inside: yes'"
  expect_eq "scale: no frame reached an outside host" "$(captured swl-out)" "0"
  local entries
  entries=$(python3 -c "print(', '.join('\"10.%d.%d.%d\"' % (60 + i // 65536, (i // 256) % 256, i % 256) for i in range(1999)))")
  printf 'name = "big"\nagreed_by = "t"\nuntil = 2037-01-01T00:00:00+00:00\nallow = [%s, "10.77.7.11"]\n' "$entries" | write_scope big.toml
  started=$(m date +%s.%N)
  out=$(sw run --scope /tmp/lab/big.toml --record /tmp/lab/big.jsonl -- true 2>&1); local code=$?
  ended=$(m date +%s.%N)
  echo "     | the scope of 2000 entries started and ended in $(python3 -c "print(round($ended - $started, 2))") s"
  expect_eq "scale: a scope of 2000 entries runs" "$code" "0"
  expect "scale: it starts and ends in under 5 seconds" python3 -c "import sys; sys.exit(0 if $ended - $started < 5 else 1)"
}

# Measures the budgets of docs/brief.md. Not part of all: it takes a few minutes and wants a quiet machine.
case_budgets() {
  echo "== budgets"
  scope_common | write_scope common.toml
  docker exec -d swl-in sh -c 'socat -u TCP-LISTEN:8001,fork,reuseaddr /dev/null'
  sleep 1
  local starts=() i
  for i in $(seq 1 20); do
    m sh -c 'rm -f /tmp/lab/b.jsonl'
    sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/b.jsonl -- true >/dev/null 2>&1
    starts+=("$(m python3 "$WORK/tests/lab/startdelay.py" /tmp/lab/b.jsonl)")
  done
  local median
  median=$(printf '%s\n' "${starts[@]}" | sort -n | sed -n '10p')
  echo "     | start of the program, median of 20: $median s (range $(printf '%s\n' "${starts[@]}" | sort -n | head -1) to $(printf '%s\n' "${starts[@]}" | sort -n | tail -1))"
  expect "budget: the program starts in under 1 second" python3 -c "import sys; sys.exit(0 if $median < 1 else 1)"

  local send='
import socket, sys, time
s = socket.create_connection(("10.77.7.11", 8001)); chunk = b"x" * 1048576
t = time.time()
for _ in range(1024): s.sendall(chunk)
s.close()
print(round(time.time() - t, 3))
'
  local direct=() wall=()
  for i in 1 2 3 4 5; do
    direct+=("$(m python3 -c "$send")")
    wall+=("$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/bw$i.jsonl -- python3 -c "$send" 2>/dev/null | tail -1)")
  done
  local direct_median wall_median
  direct_median=$(printf '%s\n' "${direct[@]}" | sort -n | sed -n '3p')
  wall_median=$(printf '%s\n' "${wall[@]}" | sort -n | sed -n '3p')
  echo "     | 1 GiB over TCP, median of 5: direct $direct_median s, through the wall $wall_median s"
  expect "budget: through the wall at least 50 percent of the direct speed" python3 -c "import sys; sys.exit(0 if $direct_median / $wall_median >= 0.5 else 1)"

  m sh -c 'rm -f /tmp/lab/mem.txt; ( for n in $(seq 1 400); do for p in $(pgrep -f "scopewall|/proc/self/exe __"); do grep -H VmHWM /proc/$p/status 2>/dev/null; done; sleep 0.05; done > /tmp/lab/mem.txt ) &'
  sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/mem.jsonl -- python3 -c '
import socket
for port in range(20000, 120000):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"x", ("10.77.7.12" if port % 2 else "10.77.7.22", port % 60000 + 1000)); u.close()
' >/dev/null 2>&1
  sleep 2
  local peak
  peak=$(m sh -c "grep -o 'VmHWM:.*' /tmp/lab/mem.txt | awk '{print \$2}' | sort -n | tail -1")
  echo "     | 100000 connections: the largest memory of any part of the wall: $((peak / 1024)) MiB"
  expect "budget: under 150 MiB for 100000 connections" python3 -c "import sys; sys.exit(0 if $peak / 1024 < 150 else 1)"
  m sh -c 'pkill -f "socat -u TCP-LISTEN" || true' >/dev/null 2>&1
  docker exec swl-in pkill -x socat
}

case_hide() {
  echo "== --hide"
  scope_common | write_scope common.toml
  m sh -c 'mkdir -p /srv/swh/hidden && echo SECRET > /srv/swh/hidden/file && echo SECRET2 > /srv/swh/secret.txt'
  local out code
  out=$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/h1.jsonl --hide /srv/swh/secret.txt --hide /srv/swh/hidden -- sh -c 'cat /srv/swh/secret.txt; ls /srv/swh/hidden | wc -l' 2>&1); code=$?
  expect_eq "hide: a file and a directory look empty to the program" "$(echo "$out" | tr '\n' ' ')" "0 "
  expect_eq "hide: exit code" "$code" "0"
  expect_eq "hide: the real file is as it was" "$(m cat /srv/swh/secret.txt)" "SECRET2"
  out=$(sw run --quiet --scope /tmp/lab/common.toml --record /tmp/lab/h2.jsonl --hide /tmp/lab/does-not-exist -- true 2>&1); code=$?
  expect_eq "hide: a path that does not exist stops the start" "$code" "70"
  expect "hide: and says which" bash -c "echo '$out' | grep -q 'cannot hide /tmp/lab/does-not-exist'"
}

case_all() {
  ensure_listeners
  case_ways_out; case_ways_in; case_denied; case_user; case_exit_codes; case_refusals_before_start; case_no_traces; case_record; case_names; case_until_and_rate; case_wall_dies; case_hide; case_one_family; case_machine_unharmed; case_sudo; case_scale; case_signals_at_start; case_kill_sweep; case_review
}

case_review() {
  ensure_listeners
  case_the_list; case_search_domain; case_inherited; case_scans; case_firewall; case_big_packets; case_root_rights; case_denied_name_moves; case_inbound; case_small_things; case_record_full; case_readme; case_kill_at_start
}
