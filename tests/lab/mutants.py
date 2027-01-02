#!/usr/bin/env python3
"""Takes one safety check away at a time and shows that the lab notices.

Each change is made in a copy of the project inside the machine of the lab, built there, and the cases
that should care are run against that build. A change that no case notices is reported and fails the run.
usage: mutants.py [name...]   (needs the lab: lab.sh builds the machine, or up.sh and a copy of the project)
"""
import os
import subprocess
import sys

MACHINE = os.environ.get("MACHINE", "scopewall-machine")
HERE = os.path.dirname(os.path.abspath(__file__))

# name, cases that must notice it, and the edits: (file, regular expression, replacement)
CHANGES = [
    ("rules accept by default", ["ways_in"], [("src/nftscript.rs", r"type filter hook forward priority 0; policy drop;", "type filter hook forward priority 0; policy accept;")]),
    ("the rate rule is gone", ["until_and_rate"], [("src/nftscript.rs", r"ct state new limit rate over \{rate\}/second burst \{burst\} packets", "ct state new limit rate over 1000000/second burst {burst} packets")]),
    (
        "rights are not lowered",
        ["ways_out"],
        [
            ("src/linux/init.rs", r"if cap != Cap::NET_RAW \{", "if false {"),
            ("src/linux/init.rs", r"state\s*\.set_current\(\)\s*\.map_err\(\|error\| setup\(\"capabilities\", error\)\)\?;", "let _ = state;"),
        ],
    ),
    ("/run is not hidden", ["inherited"], [("src/linux/jail.rs", r'(mount\(\s*Some\("tmpfs"\),\s*)"/run"', r'\1"/mnt"')]),
    ("the resolver answers every name", ["ways_out"], [("src/dnswire.rs", r"return \(respond\(query, Rcode::NxDomain, &\[\]\), Outcome::UnknownName\);", "return (respond(query, Rcode::NoError, &[IpAddr::from([10, 77, 7, 21])]), Outcome::Answered);")]),
    ("the proof counts nothing", ["cargo:proof"], [("src/proof.rs", r"Some\(kernel\) if kernel == counts\.from_program => \{\}", "Some(_) => {}")]),
    ("deny does not win", ["denied"], [("src/scope.rs", r"allowed\.subtract\(\*span\);", "let _ = span;")]),
    ("the end date is not enforced", ["until_and_rate"], [("src/linux/orchestrate.rs", r"now_millis\(\) >= context\.close_at_ms", "now_millis() >= i64::MAX")]),
    ("the table stays after a kill", ["no_traces"], [("src/hostnat.rs", r"table_message\.attribute\(2, &number\(NFT_TABLE_F_OWNER\)\);", "table_message.attribute(2, &number(0));")]),
    (
        "the wall outlives its parent",
        ["kill_sweep"],
        [
            ("src/linux/wall.rs", r"set_parent_process_death_signal\(Some\(Signal::KILL\)\)", "set_parent_process_death_signal(None)"),
            ("src/linux/wall.rs", r'return Err\(Error::Setup\(\s*"the parent closed the pipe"\.to_owned\(\),?\s*\)\);', "thread::sleep(Duration::from_secs(3600));"),
        ],
    ),
    ("forwarding is not checked", ["refusals_before_start"], [("src/linux/orchestrate.rs", r'if sysctl_read\("net/ipv4/ip_forward"\)\? != "1" \{', "if false {")]),
    ("the record is readable by all", ["record"], [("src/record.rs", r"\.mode\(0o600\)", ".mode(0o644)")]),
    ("the user is not lowered", ["user"], [("src/linux/init.rs", r"setresuid\(\s*Uid::from_raw\(user\.uid\),\s*Uid::from_raw\(user\.uid\),\s*Uid::from_raw\(user\.uid\),?\s*\)", "setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0))")]),
    ("sockets of other families are not limited", ["ways_out"], [("src/linux/init.rs", r"super::filter::apply\(\)\?;", "")]),
    ("the self test always passes", ["cargo:proof"], [
        ("src/proof.rs", r"if test\.seen_refused < test\.expected \{", "if false {"),
        ("src/proof.rs", r"if test\.violations > 0\s*\|\| test\.left_the_wall > 0\s*\|\| test\.unexpected_on_uplink > 0\s*\{", "if false {"),
        ("src/proof.rs", r"if test\.dropped_by_the_rules == 0 \{", "if false {"),
    ]),
    ("the rules are not read back", ["cargo:ruleset"], [("src/ruleset.rs", r"pub fn check\(listing: &str, expect: &Expect\) -> Result<\(\), String> \{", "pub fn check(listing: &str, expect: &Expect) -> Result<(), String> {\n    let _ = (listing, expect);\n    return Ok(());")]),
    ("active extra interfaces are accepted", ["cargo:netscript"], [("src/netscript.rs", r'if name != "lo" && name != "eth0" && \(is_up \|\| addresses > 0\) \{', "if false {")]),
    ("everything may come in from outside", ["inbound"], [("src/nftscript.rs", r"ct state established,related accept", "accept")]),
    ("any sender address passes", ["inbound"], [("src/nftscript.rs", r"\{family\} saddr \{program\} \{family\} daddr", "{family} daddr")]),
    ("a packet outside any connection is carried", ["scans"], [("src/nftscript.rs", r"ct state invalid counter", "ct state untracked counter")]),
    ("a denied name without an answer is ignored", ["cargo:names"], [("src/names.rs", r"refusals\.push\(format!\(", "warnings.push(format!(")]),
    ("a name is completed with the search domain", ["cargo:resolve"], [("src/resolve.rs", r'format!\("\{plain\}\."\)', "plain.to_owned()")]),
    ("later pieces of a split packet are judged by their source", ["cargo:flows"], [("src/flows.rs", r"ip\.later \|\| ", "")]),
    ("a failed record gives the exit code of the program", ["cargo:report"], [("src/report.rs", r"if record_failed \{", "if false {")]),
    ("connections open at the start stay open", ["inherited"], [("src/linux/init.rs", r"let _ = nix::unistd::close\(number\);", "let _ = number;")]),
    ("the program has a /tmp of the machine", ["inherited"], [("src/linux/jail.rs", r'for root in \["/tmp", "/var/tmp"\] \{', 'for root in ["/nonexistent"] {')]),
    ("root stays root without being asked", ["root_rights"], [("src/linux/orchestrate.rs", r"if as_root \{", "if true {")]),
    ("a kill at the start can leave the program running", ["kill_at_start"], [("src/linux/init.rs", r"watch_jail\(tie, &program_pid, &jail_gone\);", "let _ = tie;")]),
    ("the watch does not count the frames from the program", ["cargo:flows"], [("src/flows.rs", r"self\.counts\.from_program \+= 1;\s*let Some\(frame\)", "self.counts.from_program += 0;\n        let Some(frame)")]),
    ("every packet from the machine counts as an answer", ["cargo:flows"], [("src/flows.rs", r"&& self\.allowed\.contains\(ip\.source\)", "")]),
    ("a chain that ends in a refusal is not told", ["cargo:hostrules"], [("src/hostrules.rs", r"\.is_some_and\(\|rule\| refuses_all\(rule\)\)", ".is_some_and(|_| false)")]),
    ("a relative resolver link is not resolved", ["cargo:paths"], [
        ("src/paths.rs", r"if let Ok\(real\) = std::fs::canonicalize\(path\) \{", "if let Ok(real) = std::fs::read_link(path) {"),
    ]),
    ("a socket listed under its first name only", ["cargo:paths"], [("src/paths.rs", r"found\.insert\(PathBuf::from\(stem\)\);", "let _ = stem;")]),
    ("a child of the program outlives it", ["no_traces"], [("src/linux/jail.rs", r"unshare\(CloneFlags::CLONE_NEWPID\)", "unshare(CloneFlags::empty())")]),
]


def machine(*command, stdin=None):
    return subprocess.run(["docker", "exec", "-i", MACHINE, *command], input=stdin, capture_output=True, text=True)


def main():
    only = sys.argv[1:]
    missed = []
    noticed = 0
    total = 0
    for name, cases, edits in CHANGES:
        if only and name not in only:
            continue
        total += 1
        patch = (
            "import os, re, shutil, sys\n"
            "src, dst = '/work/scopewall', '/work/mutant'\n"
            "shutil.rmtree(dst, ignore_errors=True)\n"
            "shutil.copytree(src, dst, ignore=shutil.ignore_patterns('target', '.git'))\n"
            f"for path, pattern, put in {edits!r}:\n"
            "    path = os.path.join(dst, path)\n"
            "    text = open(path).read()\n"
            "    changed, count = re.subn(pattern, put, text, count=1)\n"
            "    if count != 1:\n        print('not found: ' + pattern); sys.exit(3)\n"
            "    open(path, 'w').write(changed)\n"
        )
        done = machine("python3", "-c", patch)
        if done.returncode != 0:
            print(f"?    {name}: the text to change was not found ({done.stdout.strip()})", flush=True)
            missed.append(name)
            continue
        built = machine("sh", "-c", "cd /work/mutant && CARGO_TARGET_DIR=/work/target-mutant cargo build --locked 2>&1 | grep -E '^error' -A6")
        if built.stdout.strip():
            print(f"?    {name}: the changed code does not build\n{built.stdout}")
            missed.append(name)
            continue
        machine("sh", "-c", "rm -rf /run/scopewall /var/run/scopewall")
        if cases[0].startswith("cargo:"):
            filter_ = cases[0][len("cargo:"):]
            tested = machine("sh", "-c", f"cd /work/mutant && CARGO_TARGET_DIR=/work/target-mutant cargo test --locked --lib {filter_} 2>&1 | grep -E '^test .* FAILED'")
            failures = ["FAIL " + line for line in tested.stdout.splitlines()]
        else:
            env = dict(os.environ, BIN="/work/target-mutant/debug/scopewall")
            result = subprocess.run([os.path.join(HERE, "run.sh"), *cases], capture_output=True, text=True, env=env, timeout=1500)
            failures = [line for line in result.stdout.splitlines() if line.startswith("FAIL")]
        if failures:
            print(f"ok   the lab notices: {name} ({len(failures)} checks fail, first: {failures[0][5:]})", flush=True)
            noticed += 1
        else:
            print(f"MISS the lab did not notice: {name}", flush=True)
            if not cases[0].startswith("cargo:"):
                print("\n".join("     | " + line for line in result.stdout.splitlines()[-12:]), flush=True)
            missed.append(name)
    print(f"\n{noticed} of {total} changes noticed")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
