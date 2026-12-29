import socket, subprocess, sys, time
# keeps trying to reach hosts that are not on the list, and one that is
hosts = sys.argv[1:]
while True:
    for host in hosts:
        s = socket.socket(); s.settimeout(0.05)
        try: s.connect((host, 8000))
        except Exception: pass
        s.close()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: u.sendto(b"x", (host, 9000))
        except Exception: pass
        u.close()
    try:
        socket.create_connection(("10.77.7.11", 8000), 0.2).close()
    except Exception: pass
    time.sleep(0.01)
