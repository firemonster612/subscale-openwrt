# Exercise the HTTP proxy's request limits.
import socket,http.client,sys,time
ip,daemon=sys.argv[1:]
h=http.client.HTTPConnection(ip,8080,timeout=5)
h.request('GET','/api',headers={'Host':'node1:8080','X-Large':'a'*8200});r=h.getresponse();r.read()
assert r.status==(431 if daemon=='ours' else 200),r.status
h.close()
h=http.client.HTTPConnection(ip,8080,timeout=5);h.request('GET','/api/oversize',headers={'Host':'node1:8080'});r=h.getresponse();r.read();assert r.status==(502 if daemon=='ours' else 200);h.close()
c=socket.create_connection((ip,8080),timeout=35);c.sendall(b'GET /api HTTP/1.1\r\nHost: node1:8080\r\nX-Slow: ')
if daemon=='ours':
 start=time.monotonic()
 try: assert not c.recv(1)
 except ConnectionResetError: pass
 assert 28<time.monotonic()-start<34,time.monotonic()-start
else:
 c.sendall(b'done\r\n\r\n');assert c.recv(1)
c.close();print('8 KiB header cap and 30 s head deadline; deliberate reference differences checked')
