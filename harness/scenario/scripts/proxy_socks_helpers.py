# Encode and decode SOCKS5 messages for the service-address probe.
import socket,struct,json

def exact(s,n):
 b=b''
 while len(b)<n:
  x=s.recv(n-len(b))
  if not x: raise EOFError('SOCKS reply truncated')
  b+=x
 return b

def address(host,port):
 if host=='100.100.100.100': a=b'\x01'+socket.inet_aton(host)
 else: a=b'\x03'+bytes([len(host)])+host.encode()
 return a+struct.pack('!H',port)

def connect(command,host,port):
 s=socket.create_connection(('127.0.0.1',11080),8);s.settimeout(8)
 s.sendall(b'\x05\x01\x00');assert exact(s,2)==b'\x05\x00'
 s.sendall(bytes([5,command,0])+address(host,port))
 h=exact(s,4);assert h[0]==5 and h[2]==0,h
 n={1:4,4:16}.get(h[3]);n=exact(s,1)[0] if n is None else n
 a=exact(s,n);p=struct.unpack('!H',exact(s,2))[0]
 return s,h[1],socket.inet_ntop(socket.AF_INET if h[3]==1 else socket.AF_INET6,a),p
