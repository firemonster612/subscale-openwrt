# Attempt a Taildrop upload from a denied sender.
import http.client,sys
c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=5)
c.request("PUT","/v0/put/denied.txt",b"denied",{"Host":"peer"})
r=c.getresponse()
print(r.status)
print(r.read().decode(),end="")
