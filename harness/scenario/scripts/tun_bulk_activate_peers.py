# Send a datagram to each synthetic TUN bulk peer.
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(1, int(sys.argv[1]) + 1):
    s.sendto(b"x", ("100.65.%d.%d" % (i >> 8, i & 255), 9))
