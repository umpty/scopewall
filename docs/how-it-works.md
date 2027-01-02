# How it works

```
scopewall run                        the host
  |-- wall   own network "W": the rules, the routes, the resolver, the watch
  |-- jail   own network "P" and own view of /run, /tmp and /proc
         |-- init   first process of its own list of processes, lowers the rights
                |-- the program
```

The program lives in a network (P) where the only thing that exists is one link to the wall (W). The wall has a second link to the host. Nothing is shared with the network of the host, so there is nothing to forget: a program cannot reach what is not there, whatever it uses (TCP, UDP, ICMP, raw packets, other protocols, IPv4 or IPv6).

**Two walls, not one.** The wall drops by default on all three paths (to it, from it and through it) and lets through only packets whose destination is on the list. The wall also has a route only for the addresses on the list. The kernel finds either one enough. The wall tests both before the program starts, by sending probes from the program side to addresses that are not on the list, once where a route exists (so that the rules have to drop it) and once where it does not.

**The list is made once.** The names of the list are looked up once, before anything starts. The addresses, less everything denied, are what is allowed. The program gets those answers from the resolver of the wall, for those names only. When the real answer changes later, the program does not see it. It is told to the person who started the run, and in the record.

**The host.** The program's packets have to leave the host, so the host needs forwarding on and one table with a translation rule for the link of the wall. That table belongs to the netlink socket of scopewall: the kernel removes it when the process ends however it ends, `kill -9` included. The links of the wall go with the networks, which go with the last process in them. Every part of the wall is tied to its parent (`PR_SET_PDEATHSIG`), so killing the parent ends them all, and the program with them. No route, rule or setting that exists on the host is changed, and the forwarding setting is only read: the host gets one temporary link, one table and the routes of that link.

**The watch.** The wall holds a packet socket that was open before the program started. The kernel says with each frame on which link it was seen and in which direction, and that decides which side it belongs to: what arrives on the inner link is the program's, what is sent on the uplink left the wall. Only the first 512 bytes of a frame are kept, so that large frames do not take the room of many small ones. The pieces of a split packet after the first are read from memory that the wall goes on to rewrite, so they are judged by their destination only; the first piece decided the rest. The kernel also says how many frames the watch had to drop, and that must be none. At the end the kernel's own counters of both links must equal what the watch saw. When they do and every frame that left was to an address on the list, the run says it stayed inside. In any other case it says what was not seen.

**The rights of the program.** The program keeps one right: sending raw packets. Everything else is dropped from the bounding set, the program cannot get rights back (`no_new_privs`), and when it was started through `sudo` it runs as the user that called `sudo`. A filter on the calls that make sockets allows only the families that belong to a network (IPv4, IPv6, raw packets, local and netlink) and refuses `io_uring`, which can make sockets without being seen by that filter. A program that cannot change a network that is not its own cannot change the wall, which lives in another one.

**What existed before the start.** `init` closes every open file above number 2 before it starts the program, so a connection that the caller had open is not the program's. The variables that point at helper programs are removed. `/run` and `/var/run` are empty in the jail, `/tmp` and `/var/tmp` are new empty ones, and every local socket that `/proc/net/unix` lists with its path is covered by an empty file, as are the sockets found in `/dev/shm` and in the home directory of the program. The list is read before the program gets its own network. The search is bounded; where it stops, it is said as a remark. A service that acts for whoever asks it, such as the socket of a container engine, is therefore not reachable, and neither is one that was made after the start in the places that were replaced. The current directory is looked up again after the mounts, and the start is refused when it lies in a place that was replaced. What cannot be covered (a mount that failed) is told, and the answer is then "not proven". Other paths can be hidden with `--hide`.

**Which user.** Through `sudo` the program runs as the user that called it. Started as root without `sudo` it runs as `nobody`, unless `--as-root` is given; then it is root with the one right, and `/proc/sys`, `/proc/sysrq-trigger`, `/proc/irq` and `/proc/bus` are read only.

**Tied to the jail.** `init` holds one end of a pipe of which the jail holds the other. When the jail is gone, whatever the moment, `init` ends the program. A death signal alone is lost when the jail died before it was asked for.
