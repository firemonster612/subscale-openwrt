# Probe HTML and response framing from a tailnet peer.
from contextlib import closing
import http.client
import json
import sys

host, port, method = sys.argv[1:]
headers = {"Host": "peer", "Connection": "close"}
if method == "POST":
    headers["Accept-Language"] = "en"
with closing(http.client.HTTPConnection(host, int(port), timeout=8)) as conn:
    conn.request("GET" if method == "denied" else method, "/v0/doctor", headers=headers)
    response = conn.getresponse()
    body = response.read().decode()
    kept = {k.lower(): v for k, v in response.getheaders() if k.lower() != "date"}
    if response.status == 404:
        assert body == ("" if method == "HEAD" else "unsupported peerapi path\n"), body
    elif method == "denied":
        assert (response.status, body) == (403, "denied; no debug access\n"), (response.status, body)
    else:
        assert response.status == 200, (response.status, body)
        assert response.getheader("Date"), kept
        assert kept["content-type"] == "text/html; charset=utf-8", kept
        if method == "HEAD":
            assert body == "" and "transfer-encoding" not in kept and "content-length" not in kept, kept
        else:
            assert kept["transfer-encoding"] == "chunked", kept
            assert body.startswith("<h1>Doctor Output</h1>\n<pre>\n") and body.endswith("</pre>\n"), body
            assert "dns-resolvers: resolver 0 is a Tailscale address: &amp;{" in body, body
    print(json.dumps({"status": response.status, "headers": kept, "body": body}))
