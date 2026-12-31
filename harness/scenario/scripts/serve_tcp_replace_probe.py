# Change the Serve target while a connection is active.
import socket,sys,json,http.client,time
ip,path,target,userspace=sys.argv[1:]
if userspace not in ('true', 'false'):
    sys.exit(f'unknown selection {userspace!r}; expected one of: true, false')
def dial(port): return socket.create_connection((ip,port),timeout=3)
def echo(c):
 c.sendall(b'old');assert c.recv(3)==b'old'
def post(config):
 h=http.client.HTTPConnection('local-tailscaled.sock')
 h.sock=socket.socket(socket.AF_UNIX);h.sock.connect(path)
 h.request('POST','/localapi/v0/serve-config',json.dumps(config))
 r=h.getresponse();assert r.status==200,(r.status,r.read());r.read();h.close()
c=dial(2222);echo(c)
post({'TCP':{'2222':{'TCPForward':'127.0.0.1:9'},'2227':{'TCPForward':target}}})
echo(c)
d=dial(2222)
try: d.sendall(b'no backend');assert not d.recv(1)
except ConnectionError: pass
finally: d.close()
d=dial(2227);echo(d);d.close()
post({})
if userspace=='true': echo(c)
else:
 try:
  c.sendall(b'gone');assert not c.recv(3)
 except ConnectionError: pass
c.close()
for i in range(20):
 try:
  d=dial(2227);d.sendall(b'closed');data=d.recv(1);d.close()
  if not data: break
 except ConnectionError: break
 time.sleep(.05)
else: raise AssertionError('retired listener still forwards')
print('target replacement, failed dial, reset; established targets and mode-specific port retirement')
