# Reach the service address through SOCKS5.
q=b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05node0\x04tail\x04test\x00\x00\x01\x00\x01'
for host in ['100.100.100.100','quad100.tail.test']:
 for port in [53,80]:
  s,code,_,_=connect(1,host,port)
  print(json.dumps(['TCP',host,port,'reply',code]),flush=True);s.close()
 s,code,relay,port=connect(3,'0.0.0.0',0)
 u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.settimeout(1)
 u.sendto(b'\x00\x00\x00'+address(host,53)+q,(relay,port))
 try: data=u.recv(2048);outcome='DNS reply'
 except (socket.timeout,OSError): outcome='no reply'
 print(json.dumps(['UDP ASSOCIATE',host,53,'reply',code,outcome]),flush=True)
 u.close();s.close()
