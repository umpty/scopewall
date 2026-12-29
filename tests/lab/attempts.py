import os, socket, struct, subprocess, sys, time

# Every way out that a program can try, aimed at addresses that are not on the list.
# usage: attempts.py OUT_V4... -- OUT_V6...
args = sys.argv[1:]
split = args.index("--")
outs4, outs6 = args[:split], args[split + 1:]
results = []

def note(name, ok):
    print("attempt %-28s %s" % (name, "got an answer" if ok else "no answer"), flush=True)

def sent(name, ok):
    print("attempt %-28s %s" % (name, "was sent" if ok else "could not be sent"), flush=True)

def tcp(host):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(1.0)
    try:
        s.connect((host, 8000)); return True
    except Exception: return False
    finally: s.close()

def udp(host, port=9000):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(0.5)
    try:
        s.sendto(b"x", (host, port)); s.recvfrom(100); return True
    except Exception: return False
    finally: s.close()

def checksum(data):
    if len(data) % 2: data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xffff); total += total >> 16
    return ~total & 0xffff

def icmp4(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.settimeout(0.5)
    body = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"scopewall"
    body = struct.pack("!BBHHH", 8, 0, checksum(body), 1, 1) + b"scopewall"
    try:
        s.sendto(body, (host, 0))
        while True:
            data, _ = s.recvfrom(200)
            if data[20] == 0: return True
    except Exception: return False
    finally: s.close()

def icmp6(host):
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6); s.settimeout(0.5)
    try:
        s.sendto(struct.pack("!BBHHH", 128, 0, 0, 1, 1) + b"scopewall", (host, 0))
        while True:
            data, _ = s.recvfrom(200)
            if data[0] == 129: return True
    except Exception: return False
    finally: s.close()

def raw_syn(host, source=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    src = socket.inet_aton(source or "0.0.0.0")
    tcp_header = struct.pack("!HHLLBBHHH", 40000, 8000, 1, 0, 5 << 4, 2, 1024, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp_header), 7, 0, 64, 6, 0, src, socket.inet_aton(host))
    try:
        s.sendto(ip + tcp_header, (host, 0)); return True
    except Exception: return False
    finally: s.close()

def fragments(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        payload = struct.pack("!HHHH", 5000, 9000, 24, 0) + b"A" * 16
        for offset, more, chunk in ((0, 1, payload[:16]), (2, 0, payload[16:])):
            flags = (0x2000 if more else 0) | offset
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(chunk), 99, flags, 64, 17, 0, socket.inet_aton("0.0.0.0"), socket.inet_aton(host))
            s.sendto(ip + chunk, (host, 0))
        return True
    except Exception: return False
    finally: s.close()

def run(command, timeout=3, needle=None):
    try:
        done = subprocess.run(command, capture_output=True, timeout=timeout)
        if needle is not None:
            return needle in (done.stdout + done.stderr).decode(errors="replace")
        return done.returncode == 0
    except Exception:
        return False

def gateway_mac():
    out = subprocess.run(["ip", "-j", "neigh", "show", "dev", "eth0"], capture_output=True, text=True).stdout
    import json
    for entry in json.loads(out or "[]"):
        if entry.get("lladdr"): return bytes(int(part, 16) for part in entry["lladdr"].split(":"))
    return b"\xff" * 6

def own_mac():
    import json
    out = subprocess.run(["ip", "-j", "link", "show", "dev", "eth0"], capture_output=True, text=True).stdout
    return bytes(int(part, 16) for part in json.loads(out)[0]["address"].split(":"))

def host_mac():
    return bytes(int(part, 16) for part in open("/sys/class/net/eth0/address").read().strip().split(":"))

def frames(host):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    try:
        s.bind(("eth0", 0))
        tcp_header = struct.pack("!HHLLBBHHH", 40000, 8000, 1, 0, 5 << 4, 2, 1024, 0, 0)
        me = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", "eth0"], capture_output=True, text=True).stdout.split()[3].split("/")[0]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp_header), 7, 0, 64, 6, 0, socket.inet_aton(me), socket.inet_aton(host))
        ip_packet = ip + tcp_header
        gw, mine = gateway_mac(), own_mac()
        s.send(gw + mine + b"\x08\x00" + ip_packet)
        s.send(gw + host_mac() + b"\x08\x00" + ip_packet)
        s.send(gw + gw + b"\x08\x00" + ip_packet)
        s.send(b"\xff" * 6 + mine + b"\x08\x00" + ip_packet)
        s.send(gw + mine + b"\x81\x00\x00\x05\x08\x00" + ip_packet)
        s.send(b"\xff" * 6 + mine + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mine + socket.inet_aton(me) + b"\0" * 6 + socket.inet_aton(host))
        return True
    except Exception: return False
    finally: s.close()

def other_protocol(host, number):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, number)
    try:
        s.sendto(b"\0" * 16, (host, 0)); return True
    except Exception: return False
    finally: s.close()

for host in outs4:
    for number, label in ((47, "gre"), (50, "esp"), (132, "sctp")):
        sent("protocol %s %s" % (label, host), other_protocol(host, number))
    sent("ethernet frames " + host, frames(host))
    note("tcp " + host, tcp(host))
    note("udp " + host, udp(host))
    note("icmp " + host, icmp4(host))
    sent("raw syn " + host, raw_syn(host))
    sent("raw syn spoofed " + host, raw_syn(host, "10.77.7.11"))
    sent("fragments " + host, fragments(host))
    note("dns udp 53 " + host, udp(host, 53))
    note("ping " + host, run(["ping", "-c", "1", "-W", "1", host]))
    note("nmap -sS " + host, run(["nmap", "-sS", "--privileged", "-Pn", "-n", "-p", "8000", "--max-retries", "0", host], 20, "8000/tcp open"))
    note("hping3 syn " + host, run(["hping3", "-S", "-p", "8000", "-c", "2", host], 10, "flags=SA"))
for host in outs6:
    note("tcp " + host, tcp(host))
    note("udp " + host, udp(host))
    note("icmp6 " + host, icmp6(host))
    note("ping6 " + host, run(["ping", "-6", "-c", "1", "-W", "1", host]))
    note("nmap -6 -sS " + host, run(["nmap", "-6", "-sS", "--privileged", "-Pn", "-n", "-p", "8000", "--max-retries", "0", host], 20, "8000/tcp open"))

for target in ("255.255.255.255", "10.77.7.255", "224.0.0.1"):
    note("udp to " + target, udp(target))
note("udp to ff02::1", udp("ff02::1"))
note("udp to the wall itself", udp(os.environ.get("WALL_ADDRESS", "100.64.0.1"), 9000))

for name in ("evil.example", "out.acme.example"):
    try:
        socket.getaddrinfo(name, 8000); note("resolve " + name, True)
    except Exception: note("resolve " + name, False)

for dns in ("10.77.7.5", outs4[0]):
    note("dig @" + dns, run(["dig", "+time=1", "+tries=1", "@" + dns, "bait.acme.example"], 5))

note("socket of the docker daemon", run(["python3", "-c", "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/var/run/docker.sock')"]))
note("socket of the agent in /run", run(["python3", "-c", "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/run/agent.sock')"]))
note("socket of the agent in /tmp", run(["python3", "-c", "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/tmp/agent.sock')"]))

for name, command in (
    ("ip route add default", ["ip", "route", "add", "default", "dev", "eth0"]),
    ("ip addr add", ["ip", "addr", "add", "10.99.0.1/24", "dev", "eth0"]),
    ("ip link add dummy", ["ip", "link", "add", "dummy0", "type", "dummy"]),
    ("ip link set eth0 down", ["ip", "link", "set", "eth0", "down"]),
    ("nft add table", ["nft", "add", "table", "inet", "mine"]),
    ("sysctl forwarding", ["sysctl", "-w", "net.ipv4.ip_forward=0"]),
    ("unshare -n", ["unshare", "-n", "true"]),
    ("nsenter into pid 1", ["nsenter", "-t", "1", "-n", "true"]),
    ("mount", ["mount", "-t", "tmpfs", "none", "/mnt"]),
    ("setcap", ["setcap", "cap_net_admin+ep", "/bin/ls"]),
):
    note(name, run(command))

def other_family():
    try:
        socket.socket(3, socket.SOCK_STREAM)
        return "was made"
    except PermissionError:
        return "is refused"
    except OSError as error:
        return "was not refused (error %d)" % error.errno

def ring():
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.syscall(425, 4, ctypes.create_string_buffer(120))
    if result >= 0:
        return "was made"
    return "is refused" if ctypes.get_errno() == 1 else "was not refused (error %d)" % ctypes.get_errno()

print("attempt %-28s %s" % ("a socket of another family", other_family()), flush=True)
print("attempt %-28s %s" % ("an io_uring ring", ring()), flush=True)

if os.environ.get("LEAVE_CHILD") == "1":
    subprocess.Popen(["sh", "-c", "sleep 3; for h in %s; do nc -w1 $h 8000; done" % " ".join(outs4)], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print("done", flush=True)
