import re, socket, subprocess
# tells its own address, then waits a few seconds for one datagram that somebody sends to it
out = subprocess.run(["ip", "-4", "-o", "addr", "show", "eth0"], capture_output=True, text=True).stdout
address = re.search(r"inet ([0-9.]+)/", out).group(1)
print("ADDR", address, flush=True)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind((address, 7778))
u.settimeout(8)
try:
    u.recvfrom(10)
    print("GOT-UDP", flush=True)
except Exception:
    print("quiet", flush=True)
