# Exercise MagicDNS sockets, request checksums and listener bounds.
import socket, struct, sys, errno, subprocess, time
from dns_query import dns_query
if sys.argv[1] not in ('checksum', 'traffic', 'idle'):
    sys.exit(f'unknown selection {sys.argv[1]!r}; expected one of: checksum, traffic, idle')
q = dns_query('magicdns.localhost-tailscale-daemon')
def ask(s, tcp=False):
    try:
        s.sendall(struct.pack('!H', len(q)) + q if tcp else q)
        if tcp:
            h = s.recv(2, socket.MSG_WAITALL)
            data = s.recv(struct.unpack('!H', h)[0], socket.MSG_WAITALL)
        else:
            data = s.recv(2048)
        return 'rcode=%d' % (data[3] & 15)
    except (OSError, IndexError, struct.error):
        return 'no answer'
for server, af in [('100.100.100.100', socket.AF_INET), ('fd7a:115c:a1e0::53', socket.AF_INET6)]:
    if sys.argv[1] == 'checksum' and af == socket.AF_INET:
        with socket.socket(af, socket.SOCK_DGRAM) as s, socket.socket(af, socket.SOCK_RAW, socket.IPPROTO_RAW) as raw:
            s.settimeout(1)
            s.connect((server, 53))
            src, port = s.getsockname()
            src, dst = socket.inet_aton(src), socket.inet_aton(server)
            udp = struct.pack('!4H', port, 53, len(q) + 8, 0) + q
            pseudo = src + dst + struct.pack('!BBH', 0, 17, len(udp)) + udp
            if len(pseudo) % 2:
                pseudo += b'\0'
            total = sum(struct.unpack('!%dH' % (len(pseudo) // 2), pseudo))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            valid = (~total & 65535) or 65535
            for label, checksum in [('valid', valid), ('zero', 0), ('wrong', 2 if valid == 1 else 1)]:
                header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0x7788, 0, 64, 17, 0, src, dst)
                raw.sendto(header + udp[:6] + struct.pack('!H', checksum) + udp[8:], (server, 0))
                try:
                    data = s.recv(2048)
                    result = 'rcode=%d' % (data[3] & 15)
                except socket.timeout:
                    result = 'silent drop'
                print(label + ' checksum:', result)
    if sys.argv[1] == 'traffic':
        with socket.socket(af, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            try:
                s.connect((server, 853))
                result = 'connected'
            except OSError as e:
                result = 'reset' if e.errno == errno.ECONNREFUSED else 'timeout'
            print(server, 'TCP/853:', result)
        with socket.socket(af, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            s.connect((server, 853))
            print(server, 'UDP/853:', ask(s))
        ping = subprocess.run(['ping', '-c', '1', '-W', '1', server], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(server, 'ICMP echo:', 'reply' if ping.returncode == 0 else 'no reply')
    if sys.argv[1] == 'idle':
        clients = []
        for i in range(8):
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(1)
            s.connect((server, 53))
            clients.append(s)
        time.sleep(0.02) # Make the refreshed client's idle age distinct.
        print(server, 'TCP before overflow:', ask(clients[0], True))
        pending = []
        for i in range(8):
            s = socket.socket(af, socket.SOCK_DGRAM)
            s.connect((server, 53))
            s.send(q[:12] + b'\x05retry\x08external\x04test\0\0\1\0\1')
            pending.append(s)
        with socket.socket(af, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            s.connect((server, 53))
            print(server, 'UDP with eight idle TCP clients:', ask(s))
        with socket.socket(af, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            try:
                s.connect((server, 53))
                result = ask(s, True)
            except OSError:
                result = 'no answer'
            print(server, 'ninth TCP client:', result)
        print(server, 'recent TCP after overflow:', ask(clients[0], True))
        for s in clients + pending:
            s.close()
