# Read the certificate Serve presents during renewal.
import socket,ssl,sys
ip,root=sys.argv[1:]
s=socket.create_connection((ip,443),timeout=60)
t=ssl.create_default_context(cafile=root).wrap_socket(s,server_hostname='node1.tail.test')
t.sendall(b'GET / HTTP/1.1\r\nHost: node1.tail.test\r\nConnection: close\r\n\r\n')
data=b''
while (b:=t.recv(4096)):data+=b
head,_,body=data.partition(b'\r\n\r\n')
print(t.getpeercert(binary_form=True).hex(),head.split(b'\r\n')[0].decode(),body.decode())
