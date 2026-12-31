# Hold a Serve TLS connection open and send traffic.
import socket,ssl,sys,time
ip,root=sys.argv[1:];ctx=ssl.create_default_context(cafile=root);ctx.set_alpn_protocols(['http/1.1'])
held=[]
for i in range(16):
 c=ctx.wrap_socket(socket.create_connection((ip,8443),timeout=10),server_hostname='node1.tail.test')
 c.sendall(b'GET / HTTP/1.1\r\nHost: node1.tail.test\r\nX-Hold: ');held.append(c)
print('held16',flush=True);time.sleep(10)
