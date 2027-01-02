<img src=".github/logo.svg" width="72" height="72" alt="">

# scopewall

Runs a program so that it cannot reach any network address outside an agreed list, and proves that afterwards.

## Install and update

Linux only, kernel 5.12 or newer.

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- scopewall
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/scopewall` and `brew upgrade`.

It needs root rights (`sudo`), the programs `ip` (iproute2) and `nft` (nftables), and forwarding switched on:

```sh
sudo sysctl -w net.ipv4.ip_forward=1
```

When the scope has IPv6 addresses, do this first. A machine that learns its IPv6 route from a router announcement loses that route the moment forwarding is switched on, and ignores the next announcement, unless announcements are accepted on purpose (the value 2). The first line does that for every interface:

```sh
for file in /proc/sys/net/ipv6/conf/*/accept_ra; do echo 2 | sudo tee "$file" > /dev/null; done
sudo sysctl -w net.ipv6.conf.all.forwarding=1
```

With forwarding on, the machine passes traffic on for the other machines on its networks. Switch it off again when the work is done:

```sh
sudo sysctl -w net.ipv4.ip_forward=0
sudo sysctl -w net.ipv6.conf.all.forwarding=0
```

scopewall never changes these settings itself. Without forwarding the program is not started.

## Usage

Write down what was agreed, in a file that only you can change (`acme.toml`):

```toml
name = "Acme 2026"
agreed_by = "J. Janssen, 2026-12-20"
until = 2037-01-31T18:00:00+01:00
allow = ["10.77.7.8/29", "shop.acme.example"]
deny = ["10.77.7.13"]
rate = 100
```

Run any program inside it. `hosts.txt` has five addresses: three in the range, one denied, and two outside:

```hosts
10.77.7.11
10.77.7.12
10.77.7.13
10.77.7.21
10.77.7.22
```

```sh
sudo scopewall run --scope acme.toml -- nmap -sS --privileged -n -Pn -p 8000 -oG - -iL hosts.txt | grep Ports:
```

```text
scope "Acme 2026": 1 range, 1 name, not 10.77.7.13, until 2037-01-31 18:00+01:00
allowed: 10.77.7.8/29, shop.acme.example = 10.77.7.11
excluded: 10.77.7.13
reachable: 3 routes once the excluded addresses are cut out
wall: on and tested (2 probes refused, none left); 1 name pinned; the program runs as tester
rate: at most 100 new connections a second, and a tenth of that more at once
refused 5 connections: 10.77.7.21:8000 (2), 10.77.7.22:8000 (2), 10.77.7.13:8000 (1)
stayed inside: yes, as far as the own network of the program goes, watched from before the start to after the end (4 packets left, all to addresses on the list)
record: acme-2026-20261229-0409.jsonl
Host: 10.77.7.11 ()	Ports: 8000/open/tcp//http-alt///
Host: 10.77.7.12 ()	Ports: 8000/open/tcp//http-alt///
Host: 10.77.7.13 ()	Ports: 8000/filtered/tcp//http-alt///
Host: 10.77.7.21 ()	Ports: 8000/filtered/tcp//http-alt///
Host: 10.77.7.22 ()	Ports: 8000/filtered/tcp//http-alt///
```

The first lines show what scopewall understood of the list, names with the addresses they got. The scan sent its probes to all five addresses. The three that were not allowed never left the machine, and nmap reports them as filtered, as it would for a firewall. The three lines after the wall are the proof: what was refused, what the watch saw, and the record. The messages of scopewall go to stderr (here they come first because `grep` holds the output of the scan until the end). The program has stdin, stdout and stderr as they are. Start it from a directory that is not under `/run`, `/tmp` or `/var/tmp`: the program does not see those places as they are on the machine.

Ask whether an address or a name is inside, with the reason. This needs no root and no network:

```sh
scopewall check --scope acme.toml 10.77.7.13
```

```text
no: 10.77.7.13: denied by 10.77.7.13, which wins over 10.77.7.8/29
```

`--at 2027-01-10T23:00:00+01:00` judges at another moment, `--resolve` looks the names up now, `--json` writes one object. When the file has names on `deny` and they are not looked up (no `--resolve`), a yes says "not certain" and the exit code is 4, because such a name may take the address away. `scopewall help run` and `scopewall help check` describe every option.

### The scope file

| Key | |
|---|---|
| `name`, `agreed_by` | Required. Shown at the start and written in the record. |
| `until` | Required. A date, a time and an offset. The run stops then. |
| `hours`, `timezone` | Optional, together. A daily window in local time, which may cross midnight. The clocks that go forward or back are followed. |
| `allow` | Required. Networks (`10.20.0.0/16`), addresses, names. Not wider than /8 for IPv4 and /32 for IPv6. Never loopback, link-local, multicast or the unspecified address. Names are plain ASCII, with no wildcards. |
| `deny` | Optional. Wins over `allow`, also for the addresses of names. |
| `rate` | Optional. At most this many new connections a second, and a tenth of that more at once. Over it, the first packet of a connection is dropped. |

Everything on the list is understood completely, or the run does not start and the line and the reason are written down. A range such as `10.20.0.12-13` is refused (write `10.20.0.12/31`). A name that has no answer, on either list, refuses the run, and so does a name with more than 16 addresses. Names are asked as complete names: the search domains of the machine are never added. A name on `deny` is looked up again every 15 seconds during the run: when it has got an address that is on the list, the run is stopped (71). Until then, for up to 15 seconds, the program can reach that address.

A file with a mistake is refused with every mistake listed, and the exit code is 3. A file that others can write to is refused too. There is no option to switch the wall off, to widen the scope or to run without one.

### What happens

- The program runs in a network of its own where only the addresses on the list can be reached. IPv4 and IPv6, TCP, UDP, ICMP and every other protocol, raw packets included, for the program and for everything it starts.
- The names on the list are looked up once, before the start. The program gets only those answers, from a resolver inside the wall. Every other name does not exist for it. When a name starts to answer differently during the run, the program still gets the old answer, and you are told, with what would have happened to the new address.
- When the wall cannot be put on, the program is not started, and scopewall says why. The wall tests itself first by sending probes from the program side to addresses that are not on the list.
- When the end date or the hours end, the wall is closed and the program is stopped. Nothing is started outside the hours.
- When scopewall is killed, even with `kill -9`, the program has no network at once and is stopped. The kernel removes what was made for it within a second.
- No route, rule or setting that exists is changed. For the time of the run the machine has one more link (`sw` and the number of the process) and one more table (`scopewall` and the number), with the routes of that link. See [docs/how-it-works.md](docs/how-it-works.md).
- The program runs as the user that called `sudo`, with one right left: sending raw packets. Started as root without `sudo`, it runs as `nobody`; `--as-root` keeps root, still with that one right, and with `/proc/sys` and `/proc/sysrq-trigger` read only.
- What existed before the start does not come along: every open file above number 2 is closed in the program, the variables that point at helper programs (`SSH_AUTH_SOCK`, `DOCKER_HOST`, `DBUS_SESSION_BUS_ADDRESS` and the like) are removed, `/run` and `/var/run` are empty, `/tmp` and `/var/tmp` are new empty ones (256 MiB each, gone when the run ends), every local socket that the kernel lists with its full path is covered, wherever it is, and so are the sockets found in `/dev/shm` and in the home directory of the program. A very large or deep home is not searched to the end, which is said at the start. A current directory in one of the replaced places stops the start.
- Before the start it writes what it understood of the list, names with their addresses.
- Packets outside any connection (the FIN, NULL and Xmas scans of nmap) cannot be carried: they are dropped, counted and told at the end, because the answer of such a scan is not real.
- When forwarded packets are dropped by a firewall of the machine, or addresses are rewritten (dnat), it says so at the start; when packets left and nothing at all came back, it says that at the end.
- The record is a file of lines of JSON, readable by you only: every connection the program tried, refused ones too, how it ended and whether it stayed inside. It holds no packet content, no arguments and no environment. See [docs/record.md](docs/record.md).

### Exit codes of `run`

| | |
|---|---|
| the code of the program | It ended by itself and it was proven that it stayed inside. |
| 70 | The wall could not be put on: nothing was started. |
| 71 | The program was stopped by the scope, or got out, or it could not be proven that it stayed inside. The last lines say which. |
| 72 | The record could not be written completely (a full disk): the answer cannot be relied on afterwards. |
| 126 | The file is there, but it is not a program that can be run. |
| 127 | The program does not exist. |
| 3 | The scope file cannot be read or has mistakes. |
| 2 | Wrong usage. |

"Stayed inside" is only said when the whole run was watched. The watch is open before the program starts, and at the end the kernel's own count of the frames from the program and of the frames that left must equal what the watch saw. A frame that cannot be explained, a count that differs, a wall that stopped, a watch that lost packets, a place that could not be covered: each of them gives "not proven" and 71, with the reason. "Yes" is about the own network of the program, which is what the wall sees; it says so. A program can also end by itself with 70, 71 or 72, so a script that must tell them apart reads the record (`end`, `program_exit`) or the last line.

### Limits

- A host on the list can pass traffic on to others. A name on a shared address (a CDN) allows everybody at that address, and the name in the TLS greeting is not looked at. With Encrypted Client Hello it could not be.
- The program is not stopped from asking a process of the same user on the same machine to connect for it, such as a terminal multiplexer or an agent that holds a shared connection. The sockets that exist at the start are covered, except one that its service made under a relative name, outside the home directory. One that is made later outside `/run`, `/var/run`, `/tmp`, `/var/tmp` and `/dev/shm` is not, and neither is one of a container that the search of the home directory does not reach. Hide other paths with `--hide`.
- A scanner that sees its probes dropped by `rate` reports ports as filtered. Give the scanner its own limit as well.
- No listener for connections coming in. A program that needs one does not work.
- No names with wildcards and no other lookups: the program cannot ask about anything else. A tool that wants to look up the name of every address finds none.
- The host decides whether forwarded packets get out. A firewall that drops them leaves the program without network, and every port of an agreed host looks filtered. scopewall says so when it sees the rule, and when nothing came back. The proof still holds.
- A rule on the machine that sends an address on the list elsewhere (dnat) is followed by the packets, and scopewall cannot see past the machine. It warns at the start when such a rule exists.
- Packets outside any connection (FIN, NULL and Xmas scans) are dropped, not carried.
- The entries that the kernel keeps for connections that were translated are removed by the kernel itself after a time.
- A program that ends while its children still run takes them with it: when the program ends, the run is over.
- A Ctrl-C in a terminal reaches the program more than once, and a program that uses Ctrl-C for itself is ended after 8 seconds. A second Ctrl-C ends the run at once: there is no summary and no answer whether it stayed inside, and the record has no last line.
- The program sees the link names of the machine in `/sys/class/net`, not its own.
- A 32-bit program on a 64-bit machine is not supported: the filter on sockets knows one kind of processor.
- A program that goes to the background ends with the run; one line says how many processes were ended.
- Only the kinds of sockets that belong to a network are allowed: IPv4, IPv6, raw packets, local sockets and the kernel's own. Sockets that are not scoped to a network (vsock, bluetooth and the like) and `io_uring` are refused.
- Addresses of cloud providers are not recognised. Ask first when a range is theirs.
- It starts in about 0.4 seconds.
- Linux only. `check` also works elsewhere.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md). The tests that make a network are `make lab`.

## License

[MIT](LICENSE)
