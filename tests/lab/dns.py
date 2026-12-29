import socket, struct, sys, os
# tiny authoritative DNS: names from /answers (lines "name addr"), re-read at every query
def lookup(name):
    found = []
    for line in open("/answers"):
        p = line.split()
        if len(p) == 2 and p[0] == name: found.append(p[1])
    return found
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.77.7.5", 53))
while True:
    d, peer = s.recvfrom(512)
    i = 12; labels = []
    while d[i]: labels.append(d[i+1:i+1+d[i]].decode()); i += d[i] + 1
    q = d[12:i+5]; name = ".".join(labels).lower(); qtype = struct.unpack(">H", d[i+1:i+3])[0]
    addrs = lookup(name)
    addr = addrs[0] if addrs else None
    v4 = [a for a in addrs if ":" not in a]
    open("/queries.log", "a").write("%s %s %d\n" % (peer[0], name, qtype))
    hdr = d[:2]
    if v4 and qtype == 1:
        r = hdr + b"\x85\x80\x00\x01" + struct.pack(">H", len(v4)) + b"\x00\x00\x00\x00" + q + b"".join(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x02\x00\x04" + socket.inet_aton(a) for a in v4)
    elif addr and ":" in addr and qtype == 28:
        r = hdr + b"\x85\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q + b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x02\x00\x10" + socket.inet_pton(socket.AF_INET6, addr)
    elif addr:
        r = hdr + b"\x85\x80\x00\x01\x00\x00\x00\x00\x00\x00" + q
    else:
        r = hdr + b"\x85\x83\x00\x01\x00\x00\x00\x00\x00\x00" + q
    s.sendto(r, peer)
