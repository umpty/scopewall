import os, socket, subprocess, sys
sw = sys.argv[1]
tcp = socket.create_connection(("10.77.7.21", 8000), 1)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for s in (tcp, udp):
    os.set_inheritable(s.fileno(), True)
child = "import os,socket\nfor n,k in ((%d,'tcp'),(%d,'udp')):\n try:\n  s=socket.socket(fileno=n)\n  s.sendto(b'x',('10.77.7.22',9000)) if k=='udp' else s.send(b'x')\n  print(k.upper()+'-WENT')\n except Exception: print(k,'closed')" % (tcp.fileno(), udp.fileno())
r = subprocess.run([sw, "run", "--scope", "/tmp/lab/inherit.toml", "--record", "/tmp/lab/inherit.jsonl", "--", "python3", "-c", child], pass_fds=[tcp.fileno(), udp.fileno()], capture_output=True, text=True, cwd="/tmp")
print(r.stdout, r.stderr, "code", r.returncode)
