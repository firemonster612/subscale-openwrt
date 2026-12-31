# Check HTTP files, ranges and path handling.
import hashlib,http.client,re,socket,sys
ip,daemon=sys.argv[1:]
h=http.client.HTTPConnection(ip,8080,timeout=10)
def req(path,method='GET',headers={}):
 h.request(method,path,headers={'Host':'node1:8080',**headers});r=h.getresponse();return r,r.read()
r,b=req('/text');assert r.status==200 and b==b'text\x00response\n' and r.getheader('Content-Type')=='text/plain; charset=utf-8'
r,b=req('/text','HEAD');assert b==b'' and r.getheader('Content-Length')=='14'
for path in ['/single.txt','/files/hello.txt','/files/link']:
 r,b=req(path);assert r.status==200 and b==b'hello world\n',(path,r.status,b)
 assert r.getheader('Last-Modified') and r.getheader('Accept-Ranges')=='bytes' and r.getheader('ETag') is None
 modified=r.getheader('Last-Modified')
 r,b=req(path,'HEAD');assert b==b'' and r.getheader('Content-Length')=='12'
 for value,want,content in [('bytes=0-4',b'hello','bytes 0-4/12'),('bytes=6-',b'world\n','bytes 6-11/12'),('bytes=-3',b'ld\n','bytes 9-11/12')]:
  r,b=req(path,headers={'Range':value});assert r.status==206 and b==want and r.getheader('Content-Range')==content,(r.status,b)
 r,b=req(path,'HEAD',{'Range':'bytes=0-4'});assert r.status==206 and b==b'' and r.getheader('Content-Length')=='5'
 r,b=req(path,headers={'If-Modified-Since':modified});assert r.status==304 and b==b''
 r,b=req(path,headers={'Range':'bytes=99-'});assert r.status==416 and r.getheader('Content-Range')=='bytes */12'
 r,b=req(path,headers={'If-None-Match':'"unused"'});assert r.status==200
for value in ['bytes=4-11,4-11','bytes=4-4'+',4-4'*16]:
 r,b=req('/single.txt',headers={'Range':value})
 assert r.status==200 and b==b'hello world\n' and r.getheader('Content-Range') is None,(r.status,b)
print('Oversized range lists return the whole file')
r,b=req('/single.txt',headers={'Range':'bytes=0-1,5-6'})
content_type=r.getheader('Content-Type')
boundary=re.fullmatch(r'multipart/byteranges; boundary=([0-9a-f]{60})',content_type or '')
assert r.status==206 and boundary and r.getheader('Content-Range') is None,(r.status,r.getheaders(),b)
assert r.getheader('Accept-Ranges')=='bytes' and r.getheader('Content-Length')==str(len(b))
token=boundary[1]
print('Multi-range GET:',r.status,content_type.replace(token,'BOUNDARY'),len(b),
      repr(b.replace(token.encode(),b'BOUNDARY')))
print('Text GET/HEAD; files and safe symlink; HEAD, prefix/open/suffix Range, 416, Last-Modified, no ETag, conditional requests')
r,b=req('/files/unknown');assert b==b'plain text\n' and r.getheader('Content-Type')=='text/plain; charset=utf-8'
r,b=req('/files/binary');assert b==b'\0\1\2' and r.getheader('Content-Type')=='application/octet-stream'
r,b=req('/files/indexed/');assert r.status==200 and b==b'hello world\n' and r.getheader('Content-Type')=='text/html; charset=utf-8'
r,b=req('/files/');assert b==b'<!doctype html>\n<meta name="viewport" content="width=device-width">\n<pre>\n<a href="a&b%3F.txt">a&amp;b?.txt</a>\n<a href="binary">binary</a>\n<a href="hello.txt">hello.txt</a>\n<a href="indexed/">indexed/</a>\n<a href="./javascript:alert%281%29">javascript:alert(1)</a>\n<a href="large/">large/</a>\n<a href="link">link</a>\n<a href="outside">outside</a>\n<a href="quote%27%5Bx%5D.txt">quote&#39;[x].txt</a>\n<a href="unknown">unknown</a>\n</pre>\n',b
modified=r.getheader('Last-Modified')
assert modified
r,b=req('/files/',headers={'If-None-Match':'*'});assert r.status==200 and b.startswith(b'<!doctype html>')
r,b=req('/files/',headers={'If-None-Match':'"unused"','If-Modified-Since':modified});assert r.status==304 and b==b'' and r.getheader('Last-Modified') is None
r,b=req('/files/large/');assert r.status==200 and r.getheader('Transfer-Encoding')=='chunked' and b.count(b'<a href=')==80,(r.status,r.getheaders(),b)
large=b
with socket.create_connection((ip,8080),timeout=10) as c:
 c.sendall(b'GET /files/large/ HTTP/1.0\r\nHost: node1:8080\r\n\r\n')
 with http.client.HTTPResponse(c) as r:
  r.begin();assert r.version==10 and r.status==200 and r.getheader('Transfer-Encoding') is None
  assert r.getheader('Content-Length') is None and r.getheader('Connection')==('close' if daemon=='ours' else None)
  b=r.read();assert b==large
  print('HTTP/1.0 listing through EOF:',hashlib.sha256(b).hexdigest())
r,b=req('/files/large/','HEAD');assert r.status==200 and b==b'' and r.getheader('Content-Length') is None
for path in ['/single.txt/child','/files/missing','/files/../../etc/passwd','/files/%2e%2e/%2e%2e/etc/passwd']:
 r,b=req(path);assert r.status==404,(path,r.status,b)
r,b=req('/files/outside');assert r.status==(403 if daemon=='ours' else 200)
r,b=req('/redirect304');assert r.status==304 and r.getheader('Location')=='/text' and r.getheader('Content-Length') is None and r.getheader('Content-Type') is None and b==b''
r,b=req('/text');assert r.status==200 and b==b'text\x00response\n'
print('mime/sniff, linked index.html, sorted escaped directory listing, directory validators, 304 redirect, traversal; root confinement is an intentional security difference')
h.close()
