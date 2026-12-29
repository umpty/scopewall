import socket, struct, sys, time
# sends router advertisements on one link, once a second, for a few seconds
name, seconds = sys.argv[1], int(sys.argv[2])
index = socket.if_nametoindex(name)
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
message = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
end = time.time() + seconds
while time.time() < end:
    try:
        s.sendto(message, ("ff02::1", 0, 0, index))
    except OSError:
        pass
    time.sleep(0.5)
