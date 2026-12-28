import os, socket, sys, threading
# a stand-in for a service on the machine that acts on behalf of whoever asks it, such as a container engine
path, target, log = sys.argv[1:4]
try: os.unlink(path)
except FileNotFoundError: pass
server = socket.socket(socket.AF_UNIX); server.bind(path); os.chmod(path, 0o666); server.listen(8)
while True:
    conn, _ = server.accept()
    try:
        out = socket.create_connection((target, 8000), 1); out.send(b"agent"); out.close()
        open(log, "a").write("agent acted for a caller\n")
    except Exception: pass
    conn.close()
