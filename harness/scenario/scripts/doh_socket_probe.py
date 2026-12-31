# Query MagicDNS and report the DoH response wire shape.
import socket, struct, sys, json, hashlib
from dns_query import dns_query
if sys.argv[1] not in ('do1', 'do2', 'do3', 'do4', 'do5', 'do6', 'do8'):
    sys.exit(f'unknown selection {sys.argv[1]!r}; expected one of: do1, do2, do3, do4, do5, do6, do8')
def ask(name, tcp=False, edns=0, ipv6=False):
    q = dns_query(name, edns)
    with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.connect(('fd7a:115c:a1e0::53' if ipv6 else '100.100.100.100',53))
        try:
            s.sendall(struct.pack('!H',len(q))+q if tcp else q)
            def read(n):
                b=b''
                while len(b)<n:
                    x=s.recv(n-len(b))
                    if not x: raise EOFError()
                    b+=x
                return b
            b=read(struct.unpack('!H',read(2))[0]) if tcp else s.recv(65535)
            return dict(n=len(b),header=b[:12].hex(),sha256=hashlib.sha256(b).hexdigest())
        except (OSError,EOFError) as e: return dict(error=type(e).__name__)
def run(name,tcp=False,edns=0,ipv6=False):
    print(json.dumps([name,tcp,edns,ipv6,ask(name,tcp,edns,ipv6)]),flush=True)
if sys.argv[1]=='do1':
    for suffix in ['external.test','http1.test']:
        for prefix in ['badstatusbody','badtypebody']:
            run(prefix+'.'+suffix)
            run('after.'+suffix)
if sys.argv[1]=='do2':
    for tcp in [False,True]:
        run('goaway.'+str(tcp).lower()+'.external.test',tcp)
        run('after.external.test',tcp)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor() as pool:
        draining=pool.submit(ask,'drain.draining.test')
        run('ready.draining.test')
        run('goaway.draining.test')
        print(json.dumps(['drained',draining.result()]),flush=True)
if sys.argv[1]=='do3':
    for tcp in [False,True]:
        run('eof.http1.test',tcp)
        run('after.http1.test',tcp)
if sys.argv[1]=='do4':
    for i in range(5): run('answer.pool%d.test'%i)
    for i in range(5): run('answer.pool%d.test'%i,True)
if sys.argv[1]=='do5':
    for tcp in [False,True]: run('answer.fivebootstrap.test',tcp)
if sys.argv[1]=='do6':
    for suffix in ['external.test','http1.test']:
        for size in [90,500,4090]:
            for tcp,edns in [(False,0),(False,512),(False,4095),(True,0)]:
                run('large.%d.'%size+suffix,tcp,edns)
        run('large.4093.'+suffix,True)
        run('large.500.'+suffix,False,4095,True)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as pool:
        for i,result in enumerate(pool.map(lambda i: ask('large.4090.%d.external.test'%i,True),range(8))):
            print(json.dumps(['parallel-large',i,result]),flush=True)
if sys.argv[1]=='do8':
    for suffix in ['external.test','http1.test']:
        for tcp in [False,True]:
            run('wrongid.'+suffix,tcp)
            run('requestid.'+suffix,tcp)
