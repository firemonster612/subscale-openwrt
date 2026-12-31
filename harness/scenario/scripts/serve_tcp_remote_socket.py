# Check whether a client can reach the local backend socket.
import socket,sys
c=socket.create_connection((sys.argv[1],2222),timeout=5);c.sendall(b'local');assert c.recv(5)==b'local';c.close()
print('local-origin echo')
