# Count leaked MagicDNS packets on the physical interface.
import socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
s.bind(('ts0', 0))
s.settimeout(0.1)
print('ready')
end, count = time.monotonic() + 8, 0
while time.monotonic() < end:
    try:
        p, addr = s.recvfrom(2048)
        if addr[2] != socket.PACKET_HOST:
            continue
        if (p[0] >> 4 == 4 and p[16:20] == socket.inet_pton(socket.AF_INET, '100.100.100.100')) or (p[0] >> 4 == 6 and p[24:40] == socket.inet_pton(socket.AF_INET6, 'fd7a:115c:a1e0::53')):
            count += 1
    except socket.timeout:
        pass
print('leaked' if count else 'none')
