# Exchange datagrams through the SOCKS5 UDP relay.
import sys
host,port=sys.argv[1],int(sys.argv[2])
s,code,relay,rport=connect(3,'0.0.0.0',0);assert code==0,code
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.settimeout(8)
if ':' in host: dst=b'\x04'+socket.inet_pton(socket.AF_INET6,host)+struct.pack('!H',port)
else: dst=address(host,port)
u.sendto(b'\x00\x00\x00'+dst+b'udp-proxy',(relay,rport))
p=u.recv(2048);assert p[:3]==b'\0\0\0' and p.endswith(b'udp-proxy'),p
s.close();u.close();print('udp-proxy')
