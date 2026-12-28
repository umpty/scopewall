<img src=".github/logo.svg" width="72" height="72" alt="">

# scopewall

Runs a program so that it cannot reach any network address outside an agreed list, and proves that afterwards.

Not released yet.

## Install and update

Linux only (kernel 5.12 or newer, x86-64 and ARM64).

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- scopewall
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/scopewall` and `brew upgrade`.

It needs root rights (`sudo`), the programs `ip` (iproute2) and `nft` (nftables), and forwarding switched on:

```sh
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1   # only when the scope has IPv6 addresses
```

scopewall never changes that setting itself. Without it the program is not started.

## Usage

Write down what was agreed, in a file that only you can change:

```toml
name = "Acme 2026"
agreed_by = "J. Janssen, 2026-12-20"
until = 2027-01-31T18:00:00+01:00
hours = "18:00-06:00"
timezone = "Europe/Amsterdam"
allow = ["10.20.0.0/16", "shop.acme.example"]
deny = ["10.20.0.7"]
rate = 100
```

Run any program inside it:

```sh
sudo scopewall run --scope acme.toml -- nmap -sS --privileged -iL hosts.txt
```

```
scope "Acme 2026": 1 ranges, 1 names, not 10.20.0.7, until 2027-01-31 18:00+01:00
wall: on and tested (4 probes refused, none left); 1 names pinned; the program runs as paul
...the output of the program...
refused 41 connections: 203.0.113.9:443 (38), 1.1.1.1:53 (3)
stayed inside: yes, watched from before the start to after the end (214 packets left, all to addresses on the list)
record: acme-2026-20261225-1402.jsonl
```

The messages of scopewall go to stderr. The program has stdin, stdout and stderr as they are.

Ask whether an address or a name is inside, with the reason. This needs no root and no network:

```sh
scopewall check --scope acme.toml 10.20.0.7
```

```
no: 10.20.0.7: denied by 10.20.0.7, which wins over 10.20.0.0/16
```

`--at 2027-01-10T23:00:00+01:00` judges at another moment, `--resolve` looks the names up now, `--json` writes one object. `scopewall help run` and `scopewall help check` describe every option.

### The scope file

| Key | |
|---|---|
| `name`, `agreed_by` | Required. Shown at the start and written in the record. |
| `until` | Required. A date, a time and an offset. The run stops then. |
| `hours`, `timezone` | Optional, together. A daily window in local time, which may cross midnight. The clocks that go forward or back are followed. |
| `allow` | Required. Networks (`10.20.0.0/16`), addresses, names. Not wider than /8 for IPv4 and /32 for IPv6. Never loopback, link-local, multicast or the unspecified address. Names are plain ASCII, with no wildcards. |
| `deny` | Optional. Wins over `allow`, also for the addresses of names. |
| `rate` | Optional. At most this many new connections a second. Over it, the first packet of a connection is dropped. |

A file with a mistake is refused with every mistake listed, and the exit code is 3. A file that others can write to is refused too. There is no option to switch the wall off, to widen the scope or to run without one.

### What happens

- The program runs in a network of its own where only the addresses on the list can be reached. IPv4 and IPv6, TCP, UDP, ICMP and every other protocol, raw packets included, for the program and for everything it starts.
- The names on the list are looked up once, before the start. The program gets only those answers, from a resolver inside the wall. Every other name does not exist for it. When a name starts to answer differently during the run, the program still gets the old answer, and you are told, with what would have happened to the new address.
- When the wall cannot be put on, the program is not started, and scopewall says why. The wall tests itself first by sending probes from the program side to addresses that are not on the list.
- When the end date or the hours end, the wall is closed and the program is stopped. Nothing is started outside the hours.
- When scopewall is killed, even with `kill -9`, the program has no network at once and is stopped. The kernel removes what was made for it within a second.
- No route, rule or setting that exists is changed. For the time of the run the machine has one more link (`sw` and the number of the process) and one more table (`scopewall` and the number), with the routes of that link. See [docs/how-it-works.md](docs/how-it-works.md).
- The program runs as the user that called `sudo`, with one right left: sending raw packets. As root it is the same minus the user.
- The record is a file of lines of JSON, readable by you only: every connection the program tried, refused ones too, how it ended and whether it stayed inside. It holds no packet content, no arguments and no environment. See [docs/record.md](docs/record.md).

### Exit codes of `run`

| | |
|---|---|
| the code of the program | It ended by itself and it was proven that it stayed inside. |
| 70 | The wall could not be put on: nothing was started. |
| 71 | The program was stopped by the scope, or got out, or it could not be proven that it stayed inside. The last lines say which. |
| 127 | The program does not exist. |
| 3 | The scope file cannot be read or has mistakes. |
| 2 | Wrong usage. |

"Stayed inside" is only said when the whole run was watched. The watch is open before the program starts, and at the end the kernel's own count of the frames from the program and of the frames that left must equal what the watch saw. A frame that cannot be explained, a count that differs, a wall that stopped, a watch that lost packets: each of them gives "not proven" and 71, with the reason.

### What it does not do

- A host on the list can pass traffic on to others. A name on a shared address (a CDN) allows everybody at that address, and the name in the TLS greeting is not looked at. With Encrypted Client Hello it could not be.
- The program is not stopped from asking a process of the same user on the same machine to connect for it, such as a terminal multiplexer. `/run`, `/var/run` and every socket in `/tmp` and `/var/tmp` are hidden from it, which covers the socket of a container engine and of the system bus. Hide other paths with `--hide`.
- A scanner that sees its probes dropped by `rate` reports ports as filtered. Give the scanner its own limit as well.
- No listener for connections coming in. A program that needs one does not work.
- No names with wildcards and no other lookups: the program cannot ask about anything else. A tool that wants to look up the name of every address finds none.
- The host decides whether forwarded packets get out. A firewall that drops them leaves the program without network. The proof still holds.
- The entries that the kernel keeps for connections that were translated are removed by the kernel itself after a time.
- A program that ends while its children still run takes them with it: when the program ends, the run is over.
- Only the kinds of sockets that belong to a network are allowed: IPv4, IPv6, raw packets, local sockets and the kernel's own. Sockets that are not scoped to a network (vsock, bluetooth and the like) and `io_uring` are refused. 32-bit programs do not run.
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
