import os, random, signal, subprocess, sys, time

sw, role, trigger, mark, rounds = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])


def processes_with(word):
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                if word in open("/proc/%s/cmdline" % name, "rb").read().decode(errors="replace"):
                    found.append(int(name))
            except OSError:
                pass
    return found


def parent_of(pid):
    try:
        return int(open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


for i in range(rounds):
    tag = "%s%d" % (mark, i)
    marker = "/srv/swk/%s.started" % tag
    command = ": > %s; exec sleep 3%d" % (marker, 1000 + i)
    proc = subprocess.Popen([sw, "run", "--quiet", "--scope", "/tmp/lab/common.toml", "--record", "/tmp/lab/%s.jsonl" % tag, "--", "sh", "-c", command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    end = time.time() + 15
    paused = []
    if trigger == "program":
        while not os.path.exists(marker) and time.time() < end:
            pass
        time.sleep(random.uniform(0, 0.006))
    else:
        while not paused and time.time() < end:
            for pid in processes_with("__init"):
                if parent_of(parent_of(pid)) == proc.pid:
                    os.kill(pid, signal.SIGSTOP)
                    paused.append(pid)
    if role == "main":
        os.kill(proc.pid, signal.SIGKILL)
    else:
        for pid in processes_with("__jail"):
            if parent_of(pid) == proc.pid:
                os.kill(pid, signal.SIGKILL)
    time.sleep(random.uniform(0.02, 0.2))
    for pid in paused:
        try:
            os.kill(pid, signal.SIGCONT)
        except OSError:
            pass
    try:
        proc.wait(timeout=15)
    except Exception:
        proc.kill()
    for name in (marker, "/tmp/lab/%s.jsonl" % tag):
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass
