# Exercise interrupted and resumed Taildrop transfers.
import hashlib,http.client,json,socket,sys,time
host,port=sys.argv[1],int(sys.argv[2])
data=b"r"*70000
s=socket.create_connection((host,port),5)
s.sendall(b"PUT /v0/put/resume.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: 1000000\r\n\r\n"+data)
s.close()
for _ in range(20):
 c=http.client.HTTPConnection(host,port,timeout=5)
 c.request("GET","/v0/put/resume.txt",headers={"Host":"peer"})
 r=c.getresponse()
 hashes=[json.loads(x) for x in r.read().splitlines()]
 c.close()
 if len(hashes)==2 and hashes[-1]["size"]==4464: break
 time.sleep(.05)
assert hashes==[{"checksum":hashlib.sha256(data[:65536]).hexdigest(),"algo":"sha256","size":65536},{"checksum":hashlib.sha256(data[65536:]).hexdigest(),"algo":"sha256","size":4464}],hashes
c=http.client.HTTPConnection(host,port,timeout=5)
c.request("PUT","/v0/put/resume.txt",b"end",{"Host":"peer","Range":"bytes=70000-"})
r=c.getresponse()
assert r.status==200,(r.status,r.read())
assert r.read()==b"{}\n"
print("two hashes; resumed at 70000")
