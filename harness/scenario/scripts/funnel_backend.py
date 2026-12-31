# Listen on the HTTP and TCP ports used by the Funnel scenario.
import socket,threading,http.server,json
class Handler(http.server.BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 def log_message(self,*a): pass
 def do_GET(self):
  body=json.dumps({k.lower():v for k,v in self.headers.items()}).encode()
  self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
web=http.server.ThreadingHTTPServer(('127.0.0.1',3000),Handler);web.daemon_threads=True
echo=socket.create_server(('127.0.0.1',3001))
def relay(c):
 with c:
  while (b:=c.recv(2048)):c.sendall(b)
def echoes():
 while True:threading.Thread(target=relay,args=(echo.accept()[0],),daemon=True).start()
for fn in (web.serve_forever,echoes):threading.Thread(target=fn,daemon=True).start()
print('ready',flush=True)
threading.Event().wait()
