# Check Serve TCP forwarding and half-close behavior.
import socket,sys,struct,time
if sys.argv[3] not in ('ref', 'ours'):
    sys.exit(f'unknown selection {sys.argv[3]!r}; expected one of: ref, ours')
ip,backend,ours=sys.argv[1],int(sys.argv[2]),sys.argv[3]=='ours'
def dial(port):
 c=socket.create_connection((ip,port),timeout=5);c.settimeout(5);return c
def read(c,n):
 b=b''
 while len(b)<n:
  v=c.recv(n-len(b))
  assert v,('unexpected EOF',len(b),n)
  b+=v
 return b
def echo(c,data=b'serve echo'):
 c.sendall(data);assert read(c,len(data))==data
for port in (2222,2224):
 c=dial(port);echo(c);c.close()
print('TCP and Unix echo')
for version in (1,2):
 c=dial(2224+version);data=b'proxy payload'
 src=socket.inet_pton(socket.AF_INET6 if ':' in ip else socket.AF_INET,c.getsockname()[0])
 dst=socket.inet_pton(socket.AF_INET6 if ':' in ip else socket.AF_INET,ip)
 if version==1:
  header=('PROXY TCP%d %s %s %d %d\r\n'%(6 if ':' in ip else 4,c.getsockname()[0],ip,c.getsockname()[1],backend)).encode()
 else:
  header=b'\r\n\r\n\0\r\nQUIT\n'+bytes((0x21,0x21 if ':' in ip else 0x11))+struct.pack('!H',len(src)*2+4)+src+dst+struct.pack('!HH',c.getsockname()[1],backend)
 c.sendall(data);assert read(c,len(header)+len(data))==header+data
 c.close()
print('PROXY v1/v2 backend port and original addresses')
c=dial(2222);c.sendall(b'WHOIS');assert read(c,3)==b'404';c.close()
print('backend Whois has no proxy identity')
c=None
try:
 c=dial(2223);c.sendall(b'denied');c.recv(1)
except (TimeoutError,ConnectionError,OSError): pass
else: raise AssertionError('ACL denied port was reachable')
finally:
 if c: c.close()
print('ACL denies configured port')
held=[]
try:
 for i in range(16):
  c=dial(2222);echo(c);held.append(c)
 data=bytes(range(256))*8
 for c in held:
  for i in range(256): echo(c,data)
 for i in range(32):
  c=dial(2222);echo(c);held.append(c)
 extra=None
 try:
  extra=dial(2222);echo(extra)
 except ConnectionError:
  assert ours,'reference unexpectedly capped'
 else: assert not ours,'49th connection admitted'
 finally:
  if extra: extra.close()
 time.sleep(.15)
 print('16 concurrent streams transfer 8 MiB; 48 concurrent streams echo')
finally:
 for c in held: c.close()
