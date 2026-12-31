# Request the userspace PeerAPI.
import http.client,sys
c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=5)
c.request('GET','/',headers={'Host':'peer'})
r=c.getresponse();body=r.read();c.close()
assert r.status==200 and b'<h1>Hello,' in body,(r.status,body)
print('200 Hello')
c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=5)
c.request('GET','/',headers={'Host':'peer','Origin':'https://example.invalid'})
r=c.getresponse();body=r.read();c.close()
assert r.status==403 and b'invalid peerapi request' in body,(r.status,body)
print('403 invalid peerapi request')
