# Check whether a disabled Serve port accepts a TCP connection.
import socket,sys
try:
 c=socket.create_connection((sys.argv[1],2223),timeout=.2);c.sendall(b'acl');c.recv(1);c.close();print('allowed')
except (TimeoutError,ConnectionError): print('denied')
