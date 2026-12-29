import socket, sys, threading, time
# usage: listen.py LOG ADDR...  - TCP 8000 and UDP 9000 on every address, log "proto peer local"
log = open(sys.argv[1], "a", buffering=1)
def tcp(addr):
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 8000)); s.listen(64)
    while True:
        c, p = s.accept()
        log.write("%.3f tcp %s %s\n" % (time.time(), p[0], addr))
        try:
            c.settimeout(2); d = c.recv(100); c.sendall(b"hello from " + addr.encode() + b"\n")
        except Exception: pass
        c.close()
def udp(addr):
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((addr, 9000))
    while True:
        d, p = s.recvfrom(100)
        log.write("%.3f udp %s %s\n" % (time.time(), p[0], addr))
        s.sendto(b"pong " + addr.encode(), p)
for a in sys.argv[2:]:
    threading.Thread(target=tcp, args=(a,), daemon=True).start()
    threading.Thread(target=udp, args=(a,), daemon=True).start()
while True: time.sleep(3600)
