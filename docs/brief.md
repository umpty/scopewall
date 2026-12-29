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

The tools below were used or read. Used means run in a container of our own on the same small network: three hosts on the list, three hosts that are not, each with a listener on TCP 8000 and UDP 9000.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| httpjail 0.6.2 | Used (the release binary, strong mode in a privileged container) | The nearest idea: the program lives in its own network and a rule decides. Guards DNS | Made for HTTP and HTTPS, the rule is about requests, not addresses. The allowed request did not come through in the first two attempts (the answer was empty) and it needs a user that called `sudo`. It drops the rights of the program completely, so `nmap -sS` stopped with "requires root privileges". No list of address ranges, no proof, no record of what was refused | The own network |
| Smokescreen 1.0.1 | Read | A proven proxy with a list, looks at the address after resolving | Only holds for programs that use a proxy | Resolving once, checking the address that is connected to |
| Scope in Burp, ZAP, Caido | Read | Good inside that tool | Holds only there | The idea of one list for everything |
| nmap `--excludefile` | Read | Simple | Each tool has its own, forgotten once. Does not stop what the target does | |
| nftables by hand | Used (the first attempts of this tool were that) | Does the work | No names, no record, easy to get wrong. A rule on the host changes the host and stays after a crash. Forgetting the IPv6 side leaves it open | The kind of rules |
| `systemd-run -p IPAddressDeny=any -p IPAddressAllow=...` | Used (an independent review put it next to this tool, with raw frames from `nmap --send-eth`) | Nearest thing that most machines already have: no setup, stops ordinary connections | A raw frame reached the outside host in that trial. A denied address cannot be cut out of an allowed range (allow wins, from its manual). No pinned names, end date, record or proof | The idea of putting the limit on the program and not on the tool |
| bubblewrap and `unshare --net` | Read | A program with no network at all | All or nothing | |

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

Measured in the lab (`tests/lab/run.sh budgets`) on a machine of 2 processors and 1.2 GB that was running nothing else, in a container on a Mac with Docker. The throughput is a comparison in turns, so it holds on another machine; the seconds do not.

| Budget | Target | Measured by | Measured |
|---|---|---|---|
| Start of the program after the command | under 1 s | the record: from `start` to `ready`, a program that exits at once, 20 runs, median | 0.39 s (0.38 to 0.41) |
| Memory of the largest part of the wall, 100,000 connections | under 150 MiB | `VmHWM` of every part, sampled while a program opened 100,000 UDP connections | 19 MiB |
| Throughput to a host on the list, through the wall | at least 50 percent of the direct path | 1 GiB over TCP, direct and through the wall in turns, 5 each, median | 1.54 s direct, 1.71 s through the wall |
| A scope of 2,000 entries, start and end | under 5 s | the lab | 0.74 s |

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
- Every way out in the list of the idea file is tried against listeners that must hear nothing: IPv6, DNS to another server, UDP, ICMP, raw packets and frames, a child that stays behind, a change of rules by the program, a service that acts for others.
- The wall is killed at every moment of the start, and nothing gets out and nothing is left behind.
- A name that changes its answer is refused and told.
- The record agrees with a capture at the hosts on the list.
