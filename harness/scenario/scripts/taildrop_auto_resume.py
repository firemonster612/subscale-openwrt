# Leave an incomplete PeerAPI PUT, or observe the next PUT on the sending TUN.
import hashlib
import http.client
import json
import socket
import struct
import sys
import time

mode, host, port, name = sys.argv[1:]
port = int(port)
path = "/v0/put/" + name

if mode == "interrupt":
    block = b"a" * 65536
    parts = [block, block]
    if name == "changed.txt":
        parts.append(b"b" * 65536)
    parts.append(b"a" * 123)
    with socket.create_connection((host, port), 5) as conn:
        conn.sendall(f"PUT {path} HTTP/1.1\r\nHost: peer\r\nContent-Length: 3145728\r\n\r\n".encode())
        conn.sendall(b"".join(parts))
        conn.shutdown(socket.SHUT_WR)
        while conn.recv(4096):
            pass
    wanted = [hashlib.sha256(part).hexdigest() for part in parts]
    for _ in range(20):
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("GET", path, headers={"Host": "peer"})
        response = conn.getresponse()
        assert response.status == 200, response.status
        hashes = [json.loads(line)["checksum"] for line in response.read().splitlines()]
        conn.close()
        if hashes == wanted:
            break
        time.sleep(.05)
    else:
        raise AssertionError(hashes)
else:
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as capture:
        capture.bind(("ts0", 0))
        capture.settimeout(5)
        print("ready")
        start = f"PUT {path} ".encode()
        while True:
            ip = capture.recv(65536)
            if len(ip) < 40 or ip[0] >> 4 != 4 or ip[9] != 6 or ip[16:20] != socket.inet_aton(host):
                continue
            tcp = ip[(ip[0] & 15) * 4:]
            if len(tcp) < 20 or struct.unpack_from("!H", tcp, 2)[0] != port:
                continue
            payload = tcp[(tcp[12] >> 4) * 4:]
            if not payload.startswith(start):
                continue
            head, end, _ = payload.partition(b"\r\n\r\n")
            assert end, head
            headers = dict(line.lower().split(b": ", 1) for line in head.split(b"\r\n")[1:])
            print(headers.get(b"range", b"-").decode(), headers.get(b"content-length", b"-").decode())
            break
