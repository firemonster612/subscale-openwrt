# Inspect the inner IP headers of a subnet ping.
import socket,struct,sys,time
src,dst=sys.argv[1:]
v6=':' in src
af=socket.AF_INET6 if v6 else socket.AF_INET
s=socket.inet_pton(af,src);d=socket.inet_pton(af,dst)
def checksum(data):
 if len(data)%2: data+=b'\0'
 value=sum(struct.unpack('!%dH'%(len(data)//2),data))
 while value>>16: value=(value&65535)+(value>>16)
 return (~value)&65535
body=struct.pack('!BBHHH',128 if v6 else 8,0,0,0x1234,5)+b'b7-ping'
pseudo=s+d+struct.pack('!I3xB',len(body),58) if v6 else b''
body=body[:2]+struct.pack('!H',checksum(pseudo+body))+body[4:]
if v6:
 header=struct.pack('!IHBB16s16s',0x60012345,len(body),58,64,s,d)
else:
 header=struct.pack('!BBHHHBBH4s4s',0x45,0,len(body)+20,0x1234,0,64,1,0,s,d)
 header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
capture=socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(3))
capture.bind(('ts0',0));capture.settimeout(4)
sender=socket.socket(af,socket.SOCK_RAW,socket.IPPROTO_RAW)
sender.sendto(header+body,(dst,0))
deadline=time.monotonic()+4
while time.monotonic()<deadline:
 packet=capture.recv(2048)
 off=40 if v6 else (packet[0]&15)*4
 if packet[0]>>4 != (6 if v6 else 4) or len(packet)<off+8: continue
 if packet[off] != (129 if v6 else 0) or packet[off+4:] != body[4:]: continue
 assert packet[(8 if v6 else 12):(24 if v6 else 16)]==d
 assert packet[(7 if v6 else 8)]==64
 if v6:
  assert struct.unpack('!I',packet[:4])[0]==0x600edcba,packet[:4].hex()
 else:
  assert struct.unpack('!H',packet[4:6])[0]==0xedcb,packet[:20].hex()
  assert checksum(packet[:off])==0
 break
else: raise RuntimeError('no subnet echo reply')
