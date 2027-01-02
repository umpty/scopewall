# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [security-tool.md](https://github.com/umpty/handbook/blob/main/blueprints/security-tool.md) and [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | rust |
| Owner | ssl |

## Problem

A tester agrees with a client on a list of networks and hosts, and then runs tools that do not know the list: scanners, fuzzers, exploit frameworks, scripts. A single wrong line in a host file, a redirect, a name that changed its address or a program that follows a link takes the test to a machine of somebody who never agreed. Most tools have a scope setting of their own and each one has it in another form. Some cannot hold it at all: `nmap` says of its own proxy option that it has no effect on finding hosts and scanning ports, and a SYN scan does not use a proxy either. Afterwards, the tester has no proof of where the traffic went.

## Users

Penetration testers and security teams on Linux who run several kinds of tools under one agreement, and who have to show what they touched. They know what a network namespace and a scope are.

## Prior art

| Tool | Gets right | Gets wrong | We take |
|---|---|---|---|
| httpjail 0.6.2 | The nearest idea: the program lives in its own network and a rule decides. Guards DNS | Made for HTTP and HTTPS, the rule is about requests, not addresses. It needs a user that called `sudo`. It drops the rights of the program completely, so `nmap -sS` stops with "requires root privileges". No list of address ranges, no proof, no record of what was refused | The own network |
| Smokescreen 1.0.1 | A proven proxy with a list, looks at the address after resolving | Only holds for programs that use a proxy | Resolving once, checking the address that is connected to |
| Scope in Burp, ZAP, Caido | Good inside that tool | Holds only there | The idea of one list for everything |
| nmap `--excludefile` | Simple | Each tool has its own, forgotten once. Does not stop what the target does | |
| nftables by hand | Does the work | No names, no record, easy to get wrong. A rule on the host changes the host and stays after a crash. Forgetting the IPv6 side leaves it open | The kind of rules |
| `systemd-run -p IPAddressDeny=any -p IPAddressAllow=...` | Nearest thing that most machines already have: no setup, stops ordinary connections | Raw frames (`nmap --send-eth`) pass it. A denied address cannot be cut out of an allowed range (allow wins). No pinned names, end date, record or proof | The idea of putting the limit on the program and not on the tool |
| bubblewrap and `unshare --net` | A program with no network at all | All or nothing | |

## What makes this one worth using

1. It holds for every program without its help. The program lives in a network where nothing else exists, so raw packets, UDP, ICMP, IPv6 and children of the program are held as well as TCP. The addresses it may reach are the only addresses there are.
2. It changes nothing on the host and leaves nothing behind. Not for other programs while it runs, not after `kill -9`: the networks go with their last process and the one table it needs belongs to its own netlink socket.
3. It says "it stayed inside" only when it saw the whole run. The watch opens before the program starts, and at the end the kernel's own packet counters must equal what the watch saw. Otherwise it says "not proven", and why.
4. When the wall cannot be put on, the program is not started. The wall tests itself with probes from the program side first.

## Stack

Rust ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3): one binary for people without a toolchain, close to the kernel (namespaces, netlink, packet sockets, capabilities). It uses `ip` and `nft` of the machine to make the links and the rules, and its own netlink for the one rule that has to go away with the process. Go was ruled out because the start of the namespaces needs control over the threads, and Python because it ships as a binary.

## Scope

- `scopewall run --scope FILE [--record FILE] [--hide PATH] [--quiet] -- PROGRAM ARGS` runs a program in the wall, enforces the end date, the hours and the rate, and writes the record.
- `scopewall check --scope FILE [--at TIME] [--resolve] [--json] ADDRESS` says yes or no with the reason.
- Names are looked up once and pinned. The resolver in the wall answers those names only.
- The record of every connection, refused ones too, and the proof.
- Completions and a manual page.

## Non goals

- Scanning, reading inside TLS (the name in the greeting is not looked at), macOS and Windows, sharing between people.
- A listener for connections coming in.
- Recognising the ranges of cloud providers (a warning when an address is theirs needs a list that goes stale).
- Wildcard names and other lookups for the program.
- Any switch to turn the wall off or to widen the list during a run.

## Updates

One command installs and updates it on Linux, with the umpty installer or Homebrew. Nothing is stored between runs except the record files that the user asked for, so there is nothing to migrate.

## Budgets

| Budget | Target | Measured by |
|---|---|---|
| Start of the program after the command | under 1 s | the record: from `start` to `ready`, a program that exits at once, 20 runs, median |
| Memory of the largest part of the wall, 100,000 connections | under 150 MiB | `VmHWM` of every part, sampled while a program opens 100,000 UDP connections |
| Throughput to a host on the list, through the wall | at least 50 percent of the direct path | 1 GiB over TCP, direct and through the wall in turns, 5 each, median |
| A scope of 2,000 entries, start and end | under 5 s | `tests/lab/run.sh scale` |

## Entry points

| Entry | Defended against |
|---|---|
| The scope file | A size limit (256 KiB), a limit of 2,000 entries, strict syntax (every entry is a network, an address or an ASCII name), no hidden characters, no ambiguous names (`0x7f.1`, `010.0.0.1`, `127.1`), no wide or special ranges, refused when others can write it, every mistake listed, no secrets in it |
| The program and its arguments | Never run through a shell, passed as a list. The record keeps the file name only |
| What the program sends | Everything is hostile: parsed with limits and no panic (property tests), counted, never stored. Packets that do not parse are counted as not seen |
| What the program asks the resolver | Size and shape checked, other names do not exist, a flood does not stop the wall |
| What the program can reach on the machine | A network of its own, a list of files of its own for `/run` and `/tmp` sockets, no rights but raw packets, no new privileges, a list of processes of its own |
| The answers of the resolver of the machine | Looked up once, special addresses dropped, deny applied, never asked again for the program |
| The environment and `PATH` | The tools `ip` and `nft` are found in fixed directories and used only when root owns them and nobody else can change them. They run with an empty environment |
| The record | Created new, readable by the owner only, names written out, no packet content |

## Deviations

- The Linux archives of the release workflow and the macOS and Windows jobs of the template do not fit a tool that runs on Linux only. The ones that cannot build it are left out when the first release is prepared.
- The tests that make a network (`make lab`) need Docker and run in their own workflow. `make test` holds the parts that need no root: the files under `src/linux/` are named in `UNCOVERED` because they need root and a kernel, and what can be decided without them lives elsewhere and is tested there.

## Done

- `make check` and `make lab` pass, and so does `make mutants`: each safety check that is taken away on purpose makes a check of the lab fail.
- No way out in the list of the idea file reaches a listener that must hear nothing: IPv6, DNS to another server, UDP, ICMP, raw packets and frames, a child that stays behind, a change of rules by the program, a service that acts for others.
- The wall is killed at every moment of the start, and nothing gets out and nothing is left behind.
- A name that changes its answer is refused and told.
- The record agrees with a capture at the hosts on the list.
