# Probe a TCP or UDP echo address from a jailed peer.
import socket, sys
if sys.argv[2] not in ('tcp', 'udp'):
    sys.exit(f'unknown selection {sys.argv[2]!r}; expected one of: tcp, udp')
udp = sys.argv[2] == 'udp'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
s.settimeout(2)
s.connect((sys.argv[1], 41444 if udp else 41443))
s.sendall(b'jailed-return-flow')
assert s.recv(1024) == b'jailed-return-flow'
