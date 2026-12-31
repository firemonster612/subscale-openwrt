# Check the HTTP proxy's requests and responses.
import socket,http.client,json,sys,concurrent.futures
ip,daemon=sys.argv[1:]
def client(): return http.client.HTTPConnection(ip,8080,timeout=10)
def request(h,path,headers={}):
 h.request('GET',path,headers={'Host':'node1:8080',**headers});r=h.getresponse();return r,r.read()
h=client()
for path,want in [('/api','/base?fixed=1'),('/api/','/base/?fixed=1'),('/api/a?x=2','/base/a?fixed=1&x=2'),('/api/deep/x','/deep/x'),('/api/a%2Fb','/base/a%2Fb?fixed=1')]:
 r,b=request(h,path);assert r.status==200,(path,r.status,b);v=json.loads(b);assert v['path']==want,(path,v)
v=json.loads(request(h,'/api',{'Tailscale-User-Login':'forged','Tailscale-User-Name':'forged','Tailscale-User-Profile-Pic':'forged','Tailscale-Funnel-Request':'?1','Tailscale-App-Capabilities':'forged','Tailscale-Headers-Info':'forged','X-Forwarded-For':'forged','X-Forwarded-Host':'forged','X-Forwarded-Proto':'forged','Connection':'X-Secret','X-Secret':'hidden'})[1])['headers']
assert v['host']=='node1:8080' and v['x-forwarded-host']=='node1:8080'
assert v['x-forwarded-for']==h.sock.getsockname()[0] and 'x-forwarded-proto' not in v
assert v['tailscale-user-login']!='forged' and v['tailscale-user-name']!='forged'
assert v['tailscale-user-login']=='user-123@fake-control.example.net' and v['tailscale-user-name']=='User 123'
assert v['tailscale-user-profile-pic']=='https://tailscale.com/static/images/marketing/team-carney.jpg'
assert v['tailscale-headers-info']=='https://tailscale.com/s/serve-headers'
assert 'tailscale-funnel-request' not in v and 'tailscale-app-capabilities' not in v and 'x-secret' not in v
print('mounts, queries, escaped paths, keep-alive, forwarded and unforgeable identity headers')
for scheme in ('http','https'):
 r,b=request(h,scheme+'://node1.tail.test:8080/api/docs?x=2',{'Host':'other:8080'})
 assert r.status==200,(r.status,b)
 v=json.loads(b);assert v['path']=='/base/docs?fixed=1&x=2' and v['headers']['host']=='node1.tail.test:8080',v
print('absolute-form requests use the URL host and send an origin-form target to the backend')
r,b=request(h,'/%61pi/a');assert r.status==404 and b==b'404 page not found\n'
r,b=request(h,'/redirect?a=1&b=2');assert r.status==307 and r.getheader('Location')=='https://node1:8080/redirect?a=1&b=2' and b==b'<a href="https://node1:8080/redirect?a=1&amp;b=2">Temporary Redirect</a>.\n\n'
r,b=request(h,'/move/from');assert r.status==302 and r.getheader('Location')=='/dest?q=1&x=2'
r,b=request(h,'/api',{'X-Large':'x'*6000});assert r.status==200 and len(json.loads(b)['headers']['x-large'])==6000
r,b=request(h,'/api/large');assert r.status==200 and len(r.getheader('X-Large'))==6000
h.request('HEAD','/api',headers={'Host':'node1:8080'});r=h.getresponse();assert r.status==201 and r.reason=='Created' and r.read()==b''
print('redirect status, templates and relative paths; 6 KiB request/response lines; HEAD response')
with socket.create_connection((ip,8080),timeout=5) as c, c.makefile('rb') as f:
 c.sendall(b'POST /api/expect HTTP/1.1\r\nHost: node1:8080\r\nExpect: 100-continue\r\nContent-Length: 3\r\nConnection: close\r\n\r\n')
 assert f.readline().startswith(b'HTTP/1.1 100 ');assert f.readline()==b'\r\n'
 c.sendall(b'abc')
 assert f.readline().startswith(b'HTTP/1.1 200 ')
 while (line:=f.readline()) not in (b'\r\n',b''): pass
 assert f.read(3)==b'abc'
print('Expect: 100-continue with a silent backend')
r,b=request(h,'/missing');assert r.status==404 and b==b'404 page not found\n'
r,b=request(h,'/down');assert r.status==502 and b==b''
h.close();h=client();r,b=request(h,'/api/chunks',{'Connection':'close'});assert r.status==200 and b==bytes(range(256))*256;h.close()
with socket.create_connection((ip,8080),timeout=10) as c:
 c.sendall(b'GET /api/chunks HTTP/1.0\r\nHost: node1:8080\r\n\r\n')
 with http.client.HTTPResponse(c) as r:
  r.begin();assert r.version==10 and r.status==200 and r.getheader('Transfer-Encoding') is None
  assert r.getheader('Content-Length') is None and r.read()==bytes(range(256))*256
print('HTTP/1.0 receives decoded chunks through EOF')
with socket.create_connection((ip,8080),timeout=5) as c, c.makefile('rb') as f:
 c.sendall(b'GET /text HTTP/1.0\r\nHost: node1:8080\r\n\r\n')
 line=f.readline();assert line==b'HTTP/1.0 200 OK\r\n',line
 while (line:=f.readline()) not in (b'\r\n',b''): pass
 assert f.read()==b'hello'
for path,interim in [(b'/api/expect',False),(b'/api/upload',True)]:
 with socket.create_connection((ip,8080),timeout=5) as c, c.makefile('rb') as f:
  c.sendall(b'POST '+path+b' HTTP/1.0\r\nHost: node1:8080\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc')
  if interim:
   line=f.readline();assert line==b'HTTP/1.0 100 Continue\r\n',line
   assert f.readline()==b'\r\n'
  line=f.readline();assert line==b'HTTP/1.0 200 OK\r\n',line
  while (line:=f.readline()) not in (b'\r\n',b''): pass
  assert f.read()==b'abc'
print('HTTP/1.0 200 OK for text and proxy, HTTP/1.0 100 Continue only when sent by the backend')
def upload(i):
 h=client();data=bytes(range(256))*2048
 h.request('POST','/api/upload',body=(data[j:j+2048] for j in range(0,len(data),2048)),headers={'Host':'node1:8080','Connection':'close'},encode_chunked=True)
 r=h.getresponse();assert r.status==200 and r.read()==data;h.close()
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool: list(pool.map(upload,range(16)))
print('404, backend-down 502, response chunks/trailers, 16 concurrent chunked uploads transfer 8 MiB')
c=socket.create_connection((ip,8080),timeout=10)
c.sendall(b'GET /api/socket HTTP/1.1\r\nHost: node1:8080\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')
head=b''
while not head.endswith(b'\r\n\r\n'): head+=c.recv(1)
assert head.startswith(b'HTTP/1.1 101 '),head
c.sendall(b'\x81\x82abcd\x09\x0b');assert c.recv(8)==b'\x81\x82abcd\x09\x0b';c.close()
print('WebSocket upgrade and bidirectional frames')
