# Check the HTTP proxy response to a failed request, with and without Connection: close.
import socket,threading
# Headers whose values do not carry Go's error text or the time.
STABLE=('content-type','x-content-type-options','connection')
def ask(req,close):
 s=socket.create_connection(('127.0.0.1',18080),8)
 s.sendall(req.replace('\r\n\r\n','\r\nConnection: close\r\n\r\n' if close else '\r\n\r\n').encode());d=b''
 while b'\r\n\r\n' not in d:
  c=s.recv(4096)
  if not c: break
  d+=c
 head,_,body=d.partition(b'\r\n\r\n');lines=head.decode().split('\r\n')
 fields=[l.split(': ',1) for l in lines[1:]]
 length=int(dict((k.lower(),v) for k,v in fields).get('content-length','0'))
 while len(body)<length:
  c=s.recv(4096)
  if not c: break
  body+=c
 s.close()
 status=lines[0].split(' ')[1]
 # After a 400 or 502 to a client that did not ask to close, the reference keeps the
 # connection open and ours closes it and says so (docs/parity/data-path.md), so that
 # Connection header is left out.
 kept=status in ('400','502') and not close
 shown=[k.lower()+('='+v if k.lower() in STABLE else '') for k,v in fields if not (kept and k.lower()=='connection')]
 print(status,'close' if close else 'keep',' '.join(shown),'' if status=='500' else repr(body))
# An origin that accepts each connection and closes it without sending a byte.
silent=socket.create_server(('127.0.0.1',0))
def hang_up():
 while True: silent.accept()[0].close()
threading.Thread(target=hang_up,daemon=True).start()
for close in (True,False):
 ask('CONNECT node0:1 HTTP/1.1\r\nHost: node0:1\r\n\r\n',close)
 ask('GET http://node0:1/ HTTP/1.1\r\nHost: node0:1\r\n\r\n',close)
 ask('GET / HTTP/1.1\r\nHost: node0\r\n\r\n',close)
 ask('GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'%silent.getsockname()[1],close)
