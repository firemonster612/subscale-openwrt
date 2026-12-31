# Provide TCP and Unix-socket backends for Serve.
import socket,threading,sys,http.client
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('127.0.0.1',int(sys.argv[3]) if len(sys.argv)>3 else 0));s.listen(32)
u=socket.socket(socket.AF_UNIX);u.bind(sys.argv[1]);u.listen(32)
print(s.getsockname()[1],flush=True)
def echo(c):
 try:
  while True:
   b=c.recv(2048)
   if not b: break
   if b==b'WHOIS':
    h=http.client.HTTPConnection('local-tailscaled.sock')
    h.sock=socket.socket(socket.AF_UNIX);h.sock.connect(sys.argv[2])
    h.request('GET','/localapi/v0/whois?addr=%s:%d'%c.getpeername())
    r=h.getresponse();c.sendall(str(r.status).encode());r.read();h.close()
   else: c.sendall(b)
 finally: c.close()
def accept(s):
 while True:
  c,_=s.accept();threading.Thread(target=echo,args=(c,),daemon=True).start()
threading.Thread(target=accept,args=(u,),daemon=True).start()
accept(s)
