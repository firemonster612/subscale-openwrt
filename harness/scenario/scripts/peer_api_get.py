# Send a request to a peer's HTTP listener.
import http.client,sys
try:
    c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=5)
    c.request('GET','/',headers={'Host':'peer'})
    r=c.getresponse();body=r.read();c.close()
    print('%d %s'%(r.status,'Hello' if b'<h1>Hello,' in body else 'other'))
except OSError as e:
    print(type(e).__name__)
