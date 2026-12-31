# Drive Funnel ingress and inspect its HTTP and TCP behavior.
import socket,ssl,sys,json
peer,root,mode,src=sys.argv[1:]
if mode not in ('on', 'off'):
    sys.exit(f'unknown selection {mode!r}; expected one of: on, off')
host,port=peer.rsplit(':',1);host=host.strip('[]')
def head(s):
 data=b''
 while not data.endswith(b'\r\n\r\n'):
  b=s.recv(1)
  if not b:break
  data+=b
 return data.decode()
def ingress(target,method='POST',headers=None):
 s=socket.create_connection((host,int(port)),timeout=15)
 h={'Host':peer,'Tailscale-Ingress-Src':src,'Tailscale-Ingress-Target':target}
 h.update(headers or {})
 s.sendall((method+' /v0/ingress HTTP/1.1\r\n'+''.join(k+': '+v+'\r\n' for k,v in h.items() if v is not None)+'\r\n').encode())
 text=head(s);status=text.split('\r\n')[0]
 if ' 101 ' in status:return s,status,''
 length=0
 for line in text.split('\r\n')[1:]:
  k,_,v=line.partition(':')
  if k.lower()=='content-length':length=int(v)
 body=b''
 while len(body)<length:body+=s.recv(length-len(body))
 s.close();return None,status,body.decode()
def refused(name,target,**kw):
 s,status,body=ingress(target,**kw);assert s is None,name
 print(name+': '+status+' '+json.dumps(body))
if mode=='on':
 s,status,_=ingress('node1.tail.test:443')
 t=ssl.create_default_context(cafile=root).wrap_socket(s,server_hostname='node1.tail.test')
 t.sendall(b'GET /hello HTTP/1.1\r\nHost: node1.tail.test\r\nConnection: close\r\nTailscale-User-Login: forged\r\nTailscale-App-Capabilities: forged\r\n\r\n')
 data=b''
 while (b:=t.recv(4096)):data+=b
 response,_,body=data.partition(b'\r\n\r\n');v=json.loads(body)
 print('https 443: '+status+' / '+response.split(b'\r\n')[0].decode()+' funnel='+v.get('tailscale-funnel-request','')+' for='+v.get('x-forwarded-for','')+' host='+v.get('x-forwarded-host','')+' proto='+v.get('x-forwarded-proto','')+' identity='+str(sorted(k for k in v if k.startswith('tailscale-user') or k.startswith('tailscale-app'))))
 s,status,_=ingress('node1.tail.test:10000')
 s.sendall(bytes(range(256))*8);got=b''
 while len(got)<2048:got+=s.recv(2048)
 assert got==bytes(range(256))*8;s.close()
 print('tcp 10000: '+status+' echoed 2048 bytes')
 refused('served without funnel','node1.tail.test:8443')
 refused('not served','node1.tail.test:9999')
 refused('other host','node2.tail.test:443')
 refused('GET','node1.tail.test:443',method='GET')
 refused('no src','node1.tail.test:443',headers={'Tailscale-Ingress-Src':None})
 refused('bad src','node1.tail.test:443',headers={'Tailscale-Ingress-Src':'203.0.113.7'})
 refused('bracketed IPv4 src','node1.tail.test:443',headers={'Tailscale-Ingress-Src':'[203.0.113.7]:1'})
 refused('no target','node1.tail.test:443',headers={'Tailscale-Ingress-Target':None})
 refused('bad target','node1.tail.test',headers={'Tailscale-Ingress-Target':'node1.tail.test'})
 refused('colons in target','a:b:443',headers={'Tailscale-Ingress-Target':'a:b:443'})
else:
 refused('funnel off','node1.tail.test:443')
