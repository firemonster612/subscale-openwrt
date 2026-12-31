"""Send independent requests so a closing reply cannot affect the next route."""

import http.client
import json
import socket
import sys
import time

host, port = sys.argv[1:]
routes = [(name, "GET", "/v0/" + name, None) for name in
          ("env", "metrics", "interfaces", "magicsock", "sockstats")]
routes += [
    ("wol-get", "GET", "/v0/wol", None),
    ("wol-empty", "POST", "/v0/wol", None),
    ("wol-bad-mac", "POST", "/v0/wol", "mac=not-a-mac"),
    ("wol", "POST", "/v0/wol?mac=ignored", "mac=02%3A00%3A00%3A00%3A00%3A01"),
]
replies = []
capture = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
capture.bind(("eth0", 0x0800))


def check_wol_packet():
    deadline = time.monotonic() + 2
    expected = b"\xff" * 6 + bytes.fromhex("020000000001") * 16
    while time.monotonic() < deadline:
        capture.settimeout(max(0.001, deadline - time.monotonic()))
        packet = capture.recv(2048)
        if len(packet) >= 28 and packet[9] == 17 and packet[16:20] == b"\xff" * 4:
            udp = (packet[0] & 15) * 4
            if packet[udp + 2:udp + 4] == b"\x00\x00" and packet[udp + 8:] == expected:
                return
    raise AssertionError("no Wake-on-LAN packet")


for name, method, path, body in routes:
    conn = http.client.HTTPConnection(host, int(port), timeout=10)
    headers = {"Host": "peer", "Connection": "close", "Accept-Language": "en"}
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    if response.status != 404:
        assert response.getheader("Date"), name
    headers = {key.lower(): value for key, value in response.getheaders() if key.lower()
               not in ("date", "content-length", "transfer-encoding", "connection")}
    replies.append({"Name": name, "Status": response.status, "Headers": headers,
                    "Body": response.read().decode()})
    conn.close()
    if name == "wol" and response.status == 200:
        check_wol_packet()
capture.close()
print(json.dumps(replies))
