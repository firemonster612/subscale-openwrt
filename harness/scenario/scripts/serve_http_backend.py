# Serve fixture responses for the HTTP proxy checks.
import http.server,socketserver,json,time
class Server(socketserver.ThreadingMixIn,http.server.HTTPServer): daemon_threads=True
class Handler(http.server.BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 def log_message(self,*args): pass
 def handle_expect_100(self):
  return True if '/expect' in self.path else super().handle_expect_100()
 def do_GET(self):
  if self.headers.get('Upgrade','').lower()=='websocket':
   self.send_response(101);self.send_header('Connection','Upgrade');self.send_header('Upgrade','websocket');self.end_headers();self.wfile.flush()
   while True:
    data=self.rfile.read(8)
    if not data: break
    self.wfile.write(data);self.wfile.flush()
   return
  if '/chunks' in self.path:
   self.send_response(200);self.send_header('Transfer-Encoding','chunked');self.end_headers()
   for i in range(32): self.wfile.write(b'800\r\n'+bytes(range(256))*8+b'\r\n');self.wfile.flush()
   self.wfile.write(b'0\r\nX-Trailer: done\r\n\r\n');return
  if '/large' in self.path or '/oversize' in self.path:
   self.send_response(200);self.send_header('X-Large','x'*(8200 if '/oversize' in self.path else 6000));self.send_header('Content-Length','0');self.end_headers();return
  data=json.dumps({'path':self.path,'headers':{k.lower():v for k,v in self.headers.items()}}).encode()
  self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
 def do_HEAD(self):
  self.send_response(201);self.send_header('Content-Length','123');self.end_headers()
 def do_POST(self):
  if self.headers.get('Transfer-Encoding')=='chunked':
   data=b''
   while True:
    n=int(self.rfile.readline().split(b';')[0],16)
    if not n: self.rfile.readline();break
    data+=self.rfile.read(n);assert self.rfile.read(2)==b'\r\n'
  else: data=self.rfile.read(int(self.headers.get('Content-Length',0)))
  self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
s=Server(('127.0.0.1',0),Handler);print(s.server_port,flush=True);s.serve_forever()
