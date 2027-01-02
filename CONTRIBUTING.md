# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- `make setup` installs the remaining tools

## The lab

`make lab-host BIN=path` runs the cases that need a whole Ubuntu 24.04 machine (the resolver of systemd, an ordinary home, ufw, firewalld); it changes that machine, so it runs in CI and on machines that are thrown away. `make lab-static` runs the cases that depend on the build through the static build that ships (musl). `make lab` makes a small network of containers (three hosts on a list, three hosts that are not, a name server and the machine that runs scopewall), builds the project in the machine and tries to get out. It needs Docker, and the machine is a privileged container of its own. It runs on its own in CI (`lab.yml`), and `make mutants` takes the safety checks away one at a time and shows that the lab notices.

Tests only go between these containers and on the loopback address. Nothing in the lab is aimed at a host of anybody else.

`tests/lab/run.sh CASE...` runs single cases (for example `ways_out`) when the lab is up (`tests/lab/up.sh`).

## Deviations from the handbook

- `UNCOVERED` in `project.mk` names `src/linux/`. Those files make and enter namespaces, talk to the kernel and need root. They are thin: what can be decided without the kernel (scope, ranges, hours, packets, the resolver, the rules, the proof, the report) is in the other files and is tested there with the coverage floor. The files under `src/linux/` are exercised by the lab.
- Two modules use `unsafe`. `src/linux/control.rs` owns an inherited pipe: the pipes between the parts of the wall are passed on by number, and Rust cannot make an owned file of a number without it. `src/linux/capture.rs` reads a frame together with the link and the direction that the kernel reports, limits how much of a frame is kept, and reads how many frames were dropped: the safe interfaces do not give those. Each block has its reason, and everything else keeps `unsafe_code = "deny"`.
