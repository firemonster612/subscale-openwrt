# Check whether the old Serve listener closes after reconfiguration.
import socket,sys
c=socket.create_connection((sys.argv[1],2228),timeout=3);c.sendall(b'foreground');assert c.recv(10)==b'foreground';c.close()
