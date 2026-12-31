import socket,ssl,http.client,json,sys  # Verify the Serve TLS response and peer certificate.
ip,root,mode=sys.argv[1:]
if mode not in ('serve-https', 'us-serve-https', 'serve-tls-tcp', 'us-serve-tls-tcp'):
    sys.exit(f'unknown selection {mode!r}; expected one of: serve-https, us-serve-https, serve-tls-tcp, us-serve-tls-tcp')
ctx=ssl.create_default_context(cafile=root);ctx.set_alpn_protocols(['h2','http/1.1'])
def dial(port,name='node1.tail.test',context=ctx):return context.wrap_socket(socket.create_connection((ip,port),timeout=15),server_hostname=name)
if 'tls-tcp' in mode:
 for name in ['node1.tail.test','unknown.tail.test',None]:
  cctx=ssl._create_unverified_context();cctx.set_alpn_protocols(['http/1.1'])
  c=dial(8444,name,cctx);assert c.selected_alpn_protocol() is None
  data=bytes(range(256))*256;c.sendall(data);got=b''
  while len(got)<len(data):got+=c.recv(2048)
  assert got==data;c.close()
 print('TLS-terminated TCP: streamed echo, fixed certificate regardless of SNI, no ALPN')
else:
 ctx.set_alpn_protocols(['http/1.1'])
 for version in [ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3]:
  ctx.minimum_version=version;ctx.maximum_version=version
  h=http.client.HTTPConnection(ip,8443);h.sock=dial(8443)
  for path in ['/','/secure/']:
   h.request('GET',path,headers={'Host':'unrelated.invalid','X-Forwarded-Proto':'forged'});r=h.getresponse();body=r.read();assert r.status==200,(r.status,body)
   v=json.loads(body);assert v['x-forwarded-proto']=='https' and v['x-forwarded-host']=='unrelated.invalid'
  h.request('HEAD','/');r=h.getresponse();assert r.status==200 and r.read()==b'' and r.getheader('Content-Length')=='77';h.close()
 for name in ['unknown.tail.test',None]:
  try:c=dial(8443,name,ssl._create_unverified_context())
  except ssl.SSLError:pass
  else:c.close();raise AssertionError('accepted unknown or absent HTTPS SNI')
 old=ssl._create_unverified_context();old.minimum_version=ssl.TLSVersion.TLSv1;old.maximum_version=ssl.TLSVersion.TLSv1_1;old.set_ciphers('ALL:@SECLEVEL=0')
 try:c=dial(8443,context=old)
 except ssl.SSLError:pass
 else:c.close();raise AssertionError('accepted TLS 1.1')
 print('HTTPS TLS 1.2/1.3, trusted fake-CA chain, SNI routing, HEAD, proxy headers and TLS backend; unknown/absent SNI and TLS 1.1 rejected')
