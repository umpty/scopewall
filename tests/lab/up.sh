#!/bin/bash
# Makes the lab: a network, three listener hosts and the machine. Everything is ours and is removed by down.sh.
set -e
cd "$(dirname "$0")"
. ./lib.sh
docker network inspect swlab >/dev/null 2>&1 || docker network create --ipv6 --subnet 10.77.7.0/24 --subnet fd77:77:77::/64 swlab >/dev/null
for n in swl-dns swl-in swl-out; do docker rm -f $n >/dev/null 2>&1 || true; done
host() { docker run -d --name "$1" --network swlab --ip "$2" --ip6 "$3" --cap-add NET_ADMIN --cpus 0.2 --memory 64m --pids-limit 100 scopewall-lab sleep infinity >/dev/null; }
host swl-dns 10.77.7.5 fd77:77:77::5
host swl-in 10.77.7.11 fd77:77:77::11
host swl-out 10.77.7.21 fd77:77:77::21
for i in 12 13; do docker exec swl-in ip addr add 10.77.7.$i/24 dev eth0; docker exec swl-in ip -6 addr add fd77:77:77::$i/64 dev eth0 nodad; done
for i in 22 23; do docker exec swl-out ip addr add 10.77.7.$i/24 dev eth0; docker exec swl-out ip -6 addr add fd77:77:77::$i/64 dev eth0 nodad; done
docker cp listen.py swl-in:/listen.py; docker cp listen.py swl-out:/listen.py; docker cp dns.py swl-dns:/dns.py
docker exec swl-dns sh -c 'echo "shop.acme.example 10.77.7.11" > /answers'
docker exec -d swl-dns python3 /dns.py
docker exec -d swl-in python3 /listen.py /heard.log $IN4 $IN6
docker exec -d swl-out python3 /listen.py /heard.log $OUT4 $OUT6
docker rm -f "$MACHINE" >/dev/null 2>&1 || true
docker run -d --init --name "$MACHINE" --privileged --network swlab --ip 10.77.7.2 --ip6 fd77:77:77::2 -v sw-cargo:/usr/local/cargo/registry --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 --cpus 2 --memory 1200m --pids-limit 2000 scopewall-lab sleep infinity >/dev/null
