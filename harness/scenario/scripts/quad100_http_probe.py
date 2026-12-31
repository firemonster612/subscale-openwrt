# Probe the service-address HTTP endpoints.
import socket, http.client, json, sys
if sys.argv[1] not in ('true', 'false'):
    sys.exit(f'unknown selection {sys.argv[1]!r}; expected one of: true, false')
omitted = sys.argv[1] == 'true'
for ip in ['100.100.100.100','fd7a:115c:a1e0::53']:
    host = '['+ip+']' if ':' in ip else ip
    for port in ([53,80,8080,853] if omitted else [80,8080,853]):
        cases = [('GET',host,'/')] if port != 80 or omitted else [('GET',host,'/'),('HEAD',host,'/'),('GET',host,'/other'),('GET','evil.example','/'),('GET',host+':80','/'),('POST',host,'/')]
        for method, h, path in cases:
            s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_STREAM)
            s.settimeout(1)
            try:
                s.connect((ip,port))
            except OSError as e:
                result = 'refused' if isinstance(e,ConnectionRefusedError) else 'timeout'
            else:
                try:
                    s.sendall(('%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'%(method,path,h)).encode())
                    r = http.client.HTTPResponse(s,method=method)
                    r.begin()
                    result = [r.status,sorted((k.lower(),v) for k,v in r.getheaders() if k.lower() not in ['date','connection']),r.read().decode()]
                except socket.timeout: result = 'timeout'
                except (OSError,http.client.HTTPException): result = 'closed'
            finally: s.close()
            print(json.dumps([ip,port,method,h,path,result]))
