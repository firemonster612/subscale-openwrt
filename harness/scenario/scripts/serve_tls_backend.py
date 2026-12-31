# Provide the local HTTP and TLS backends for Serve.
import socket,threading,http.server,ssl,sys,json,os
directory=sys.argv[1]
class Handler(http.server.BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 def log_message(self,*a): pass
 def do_GET(self):
  body=json.dumps({k.lower():v for k,v in self.headers.items()}).encode()
  self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def do_HEAD(self):
  self.send_response(200);self.send_header('Content-Length','77');self.end_headers()
class Server(http.server.ThreadingHTTPServer):
 daemon_threads=True
 def get_request(self):
  c,addr=super().get_request()
  if self.secure:
   ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(os.path.join(directory,'node1.tail.test.crt'),os.path.join(directory,'node1.tail.test.key'));c=ctx.wrap_socket(c,server_side=True)
  return c,addr
p=Server(('127.0.0.1',0),Handler);p.secure=False
t=Server(('127.0.0.1',0),Handler);t.secure=True
e=socket.socket();e.bind(('127.0.0.1',0));e.listen(32)
def echo(c):
 try:
  while True:
   b=c.recv(2048)
   if not b: break
   c.sendall(b)
 finally: c.close()
def echoes():
 while True:
  c,_=e.accept();threading.Thread(target=echo,args=(c,),daemon=True).start()
for fn in (p.serve_forever,t.serve_forever,echoes):threading.Thread(target=fn,daemon=True).start()
print(p.server_port,t.server_port,e.getsockname()[1],flush=True)
threading.Event().wait()
