# Query the exit node's PeerAPI DNS endpoint and check access restrictions.
import http.client,sys,base64,json
from dns_query import dns_query
host,port,index=sys.argv[1],int(sys.argv[2]),sys.argv[3]
q = dns_query('external.test')
def ask(method,path,body=None,headers={}):
 c=http.client.HTTPConnection(host,port,timeout=8)
 c.request(method,path,body,headers)
 r=c.getresponse();data=r.read();c.close()
 if r.getheader('Content-Type')=='application/dns-message': data='rcode=%d'%(data[3]&15)
 else: data=data.decode()
 print(json.dumps([method,path,r.status,r.getheader('Content-Type'),data]))
if index=='2':
 ask('POST','/dns-query',q,{'Content-Type':'application/dns-message'})
else:
 ask('POST','/dns-query',q,{'Content-Type':'application/dns-message'})
 ask('GET','/dns-query?dns='+base64.urlsafe_b64encode(q).decode().rstrip('='))
 ask('GET','/dns-query?q=external.test')
 ask('GET','/dns-query?q=secret.blocked.test')
 ask('PUT','/dns-query')
 ask('GET','/dns-query')
 ask('GET','/dns-query?dns=invalid=')
 ask('POST','/dns-query',q,{'Content-Type':'text/plain'})
 ask('POST','/dns-query',b'bad',{'Content-Type':'application/dns-message'})
 ask('GET','/v0/dnsfwd')
 ask('GET','/v0/doctor')
 ask('PUT','/v0/put/test.txt',b'file')
 ask('GET','/v0/connector/transit-ip')
 ask('POST','/v0/wol')
 ask('GET','/unknown')
 ask('GET','/dns-query',headers={'Origin':'https://attacker.invalid'})
