import socket, struct
# one datagram to an agreed host, with a source address that is not the program's
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 0, 1, 0, 64, 17, 0, socket.inet_aton("192.0.2.7"), socket.inet_aton("10.77.7.12"))
s.sendto(header + struct.pack("!HHHH", 5555, 9000, 12, 0) + b"hoax", ("10.77.7.12", 0))
print("sent")
