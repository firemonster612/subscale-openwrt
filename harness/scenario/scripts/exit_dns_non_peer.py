# Try to reach the PeerAPI listener from the physical network.
import socket,sys
s=socket.socket();s.settimeout(1)
try:
 s.connect((sys.argv[1],int(sys.argv[2])));print('accepted')
except OSError: print('rejected')
