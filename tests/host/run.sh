#!/bin/bash
# The cases that a lab in a container cannot show: the resolver file, the home directory, the helper sockets and the
# firewalls of an ordinary Ubuntu 24.04 machine. The hosts are network namespaces on this machine.
# It changes the firewall and installs packages, so it is only for a machine that is thrown away afterwards.
# usage: sudo SCOPEWALL_THROWAWAY=yes tests/host/run.sh BINARY
set -u
[ "${SCOPEWALL_THROWAWAY:-}" = yes ] && [ "$(id -u)" = 0 ] && [ -x "${1:-}" ] || {
  echo "usage: sudo SCOPEWALL_THROWAWAY=yes $0 BINARY (only on a machine that is thrown away)" >&2
  exit 2
}
BIN=$(readlink -f "$1")
DIR=/srv/swhost
PASSED=0
FAILED=0
pids=()

ok() { PASSED=$((PASSED + 1)); echo "ok   $1"; }
bad() { FAILED=$((FAILED + 1)); echo "FAIL $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/       /' | head -20; return 0; }
has() { if printf '%s\n' "$2" | grep -q -- "$3"; then ok "$1"; else bad "$1" "$2"; fi; }
lacks() { if printf '%s\n' "$2" | grep -q -- "$3"; then bad "$1" "$2"; else ok "$1"; fi; }
equals() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected $3, got $2"; fi; }

forward_policy=$(iptables -S FORWARD | head -1 | awk '{print $3}')
cleanup() {
  systemctl stop firewalld >/dev/null 2>&1
  ufw --force disable >/dev/null 2>&1
  iptables -P FORWARD "$forward_policy"
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
  ip netns del swhost 2>/dev/null
  rm -f /etc/systemd/resolved.conf.d/swhost.conf
  systemctl restart systemd-resolved
  userdel -r swtester >/dev/null 2>&1
  if [ -n "$resolv_link" ]; then ln -sfn "$resolv_link" /etc/resolv.conf; else mv /etc/resolv.conf.swhost /etc/resolv.conf; fi
  rm -rf "$DIR"
}
trap cleanup EXIT
resolv_link=$(readlink /etc/resolv.conf)
[ -n "$resolv_link" ] || cp /etc/resolv.conf "$(dirname /etc/resolv.conf)/resolv.conf.swhost"

mkdir -p "$DIR/records"
chmod 755 "$DIR" "$DIR/records"
printf 'name = "host lab"\nagreed_by = "tester"\nuntil = 2037-01-01T00:00:00+00:00\nallow = ["10.77.8.8/29"]\n' > "$DIR/scope.toml"
chmod 644 "$DIR/scope.toml"

# a machine that announces its names on every new link, as many desktops and servers do
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nLLMNR=yes\nMulticastDNS=yes\n' > /etc/systemd/resolved.conf.d/swhost.conf
systemctl restart systemd-resolved
# the resolver file as Ubuntu installs it
if [ "${FLAT_RESOLV:-}" = yes ]; then
  ln -sfn /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
else
  ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
fi

ip netns add swhost
ip link add swh0 type veth peer name swh1 netns swhost
ip addr add 10.77.8.1/24 dev swh0
ip link set swh0 up
ip -n swhost addr add 10.77.8.9/24 dev swh1
ip -n swhost addr add 10.77.8.21/24 dev swh1
ip -n swhost link set swh1 up
ip -n swhost link set lo up
ip netns exec swhost python3 -m http.server 8000 --directory "$DIR/records" >/dev/null 2>&1 &
pids+=($!)
sysctl -qw net.ipv4.ip_forward=1
iptables -P FORWARD ACCEPT

# an ordinary home: a tool installed with pipx and a Go module lie deeper than eight directories
useradd --create-home swtester
home=$(getent passwd swtester | cut -d: -f6)
mkdir -p "$home/.local/share/pipx/venvs/tool/lib/python3/site-packages/tool/core/parts" "$home/go/pkg/mod/golang.org/x/crypto/internal/poly1305/_asm/gen/out" "$home/.ssh"
chown -R swtester: "$home"

cat > "$DIR/helper.py" <<'PY'
import os, socket, sys, time
# a service that acts for whoever asks it; with "renamed" it makes its socket the way a shared ssh connection does
path = sys.argv[1]
server = socket.socket(socket.AF_UNIX)
if sys.argv[2:] == ["renamed"]:
    server.bind(path + ".AbCdEfGhIjKlMnOp")
    os.link(path + ".AbCdEfGhIjKlMnOp", path)
    os.unlink(path + ".AbCdEfGhIjKlMnOp")
else:
    server.bind(path)
os.chmod(path, 0o777)
server.listen(8)
while True:
    server.accept()[0].close()
PY
cat > "$DIR/reach.py" <<'PY'
import socket, sys
for path in sys.argv[1:]:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(path)
        print("REACHED", path)
    except OSError:
        print("closed", path)
PY
chmod 644 "$DIR/helper.py" "$DIR/reach.py"
mkdir -p "$DIR/helpers"
chmod 755 "$DIR/helpers"
helpers=("$DIR/helpers/plain.sock" "$DIR/helpers/master" "$home/.ssh/cm")
python3 "$DIR/helper.py" "${helpers[0]}" & pids+=($!)
python3 "$DIR/helper.py" "${helpers[1]}" renamed & pids+=($!)
python3 "$DIR/helper.py" "${helpers[2]}" & pids+=($!)
sleep 2

sw() {
  (cd / && env SUDO_UID="$(id -u swtester)" SUDO_GID="$(id -g swtester)" SUDO_USER=swtester timeout 120 "$BIN" run --scope "$DIR/scope.toml" --record "$DIR/records/$(date +%s%N).jsonl" -- "$@") 2>&1
}
get=(curl -s -m 5 -o /dev/null -w 'answer %{http_code}\n' http://10.77.8.9:8000/)

echo "== an ordinary machine"
echo "     | /etc/resolv.conf -> $(readlink /etc/resolv.conf)"
[ "${FLAT_RESOLV:-}" = yes ] || has "machine: the resolver file is the relative link that systemd-resolved makes" "$(readlink /etc/resolv.conf)" '^\.\./run/'
out=$(sw "${get[@]}"); code=$?
equals "start: the run starts and ends with the code of the program" "$code" 0
has "start: the agreed host answers" "$out" 'answer 200'
has "home: with an ordinary home directory it says stayed inside: yes" "$out" 'stayed inside: yes'
has "home: and says what it did not search, as a remark" "$out" 'warning: .*searched completely'
lacks "start: no note about missing answers when the host answered" "$out" 'no answer came back'
out=$(sw getent hosts localhost); has "start: names can be looked up inside" "$out" localhost
out=$(sw python3 "$DIR/reach.py" "${helpers[@]}")
for helper in "${helpers[@]}"; do has "helpers: $helper is closed" "$out" "closed $helper"; done

firewall_case() {
  local name=$1 out
  out=$(sw "${get[@]}")
  lacks "$name: the agreed host does not answer through it" "$out" 'answer 200'
  has "$name: the start warns" "$out" 'warning: this machine .*forwarded packets'
  equals "$name: and warns once" "$(printf '%s\n' "$out" | grep -c 'forwarded packets by default\|refuses forwarded packets')" 1
  has "$name: the end says that no answer came back" "$out" 'no answer came back at all'
}

echo "== ufw, as installed"
iptables -P FORWARD "$forward_policy"
ufw allow 22/tcp >/dev/null
ufw --force enable >/dev/null
firewall_case ufw
ufw --force disable >/dev/null
iptables -P FORWARD ACCEPT

echo "== firewalld, as installed"
if ! command -v firewall-cmd >/dev/null; then
  apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q firewalld >/dev/null
fi
systemctl start firewalld
sleep 3
equals "firewalld: it runs" "$(firewall-cmd --state 2>&1)" running
echo "     | last rules of its forward chain:"
nft list chain inet firewalld filter_FORWARD 2>&1 | tail -6 | sed 's/^/     | /'
iptables -P FORWARD ACCEPT
firewall_case firewalld
systemctl stop firewalld

echo
echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
