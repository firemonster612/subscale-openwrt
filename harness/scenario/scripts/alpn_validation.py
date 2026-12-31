# Request the TLS-ALPN validation certificate.
import socket,ssl,sys
peer,domain=sys.argv[1:]
host,port=peer.rsplit(':',1)
s=socket.create_connection((host.strip('[]'),int(port)),timeout=15)
s.sendall(('POST /v0/ingress HTTP/1.1\r\nHost: '+peer+'\r\nTailscale-Ingress-Src: 203.0.113.7:4321\r\nTailscale-Ingress-Target: '+domain+':443\r\n\r\n').encode())
head=b''
while not head.endswith(b'\r\n\r\n'):
 b=s.recv(1)
 if not b:break
 head+=b
assert b' 101 ' in head.split(b'\r\n')[0],head
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
ctx.set_alpn_protocols(['acme-tls/1'])
t=ctx.wrap_socket(s,server_hostname=domain)
print(t.getpeercert(binary_form=True).hex(),t.selected_alpn_protocol())
