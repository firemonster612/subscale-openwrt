// Compare authorized WebDAV requests that cross PeerAPI and reach the share owner's child.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
)

const drivePeerPrefix = "/v0/drive"

const drivePeerClient = `
import http.client, json, sys
host, method, path, header_json, chunked = sys.argv[1:]
headers = {k: v[0] for k, v in (json.loads(header_json) or {}).items()}
body = sys.stdin.buffer.read()
conn = http.client.HTTPConnection(host, timeout=4)
if chunked == "true":
    conn.request(method, path, body=(body[i:i+1513] for i in range(0, len(body), 1513)),
                 headers=headers, encode_chunked=True)
else:
    conn.request(method, path, body=body or None, headers=headers)
try:
    res = conn.getresponse()
    print(json.dumps({"status": res.status, "body": res.read().decode(),
                      "lock": res.getheader("Lock-Token", ""),
                      "csp": res.getheader("Content-Security-Policy", ""),
                      "frame": res.getheader("X-Frame-Options", ""),
                      "nosniff": res.getheader("X-Content-Type-Options") == "nosniff"}))
except (ConnectionResetError, http.client.RemoteDisconnected):
    print('{"closed": true}')
`

type drivePeerResponse struct {
	Status  int    `json:"status"`
	Body    string `json:"body"`
	Lock    string `json:"lock"`
	CSP     string `json:"csp"`
	Frame   string `json:"frame"`
	Nosniff bool   `json:"nosniff"`
	Closed  bool   `json:"closed"`
}

func drivePeerRequest(ctx context.Context, n *node, host string, tc driveCase) (drivePeerResponse, error) {
	var res drivePeerResponse
	headers, err := json.Marshal(tc.header)
	if err != nil {
		return res, err
	}
	cmd := sys.InNetns(ctx, n.netns(), "python3", "-c", drivePeerClient,
		host, tc.method, tc.path, string(headers), fmt.Sprint(tc.chunked))
	cmd.Stdin = strings.NewReader(tc.body)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return res, fail("PeerAPI %s %s: %v: %s", tc.method, tc.path, err, out)
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return res, fmt.Errorf("decode PeerAPI reply: %w", err)
	}
	return res, nil
}

func drivePeerProxy(r scenarioRun, dir string) error {
	client := r.nodes[1]
	clientKey, err := client.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(clientKey, tailcfg.NodeCapMap{nodecap.TaildriveAccess: nil})
	urls, err := peerAPIURLs(r.ctx, r.nodes[0])
	if err != nil {
		return err
	}
	host := urls[0]
	if err := writeDrivePeerFixture(dir); err != nil {
		return err
	}
	if err := driveWaitDiscovery(r, false); err != nil {
		return err
	}
	r.record("Quad100 without drive-sharer", "peer hidden")
	r.t.control.SetGlobalAppCaps(tailcfg.PeerCapMap{peercap.TaildriveSharer: nil})
	const file = drivePeerPrefix + "/docs/hello.txt"
	probe := driveCase{method: http.MethodGet, path: file}
	if err := driveWaitPeer(r, host, probe, 403, "taildrive not permitted\n"); err != nil {
		return err
	}
	if err := drivePeerHidden(r, host); err != nil {
		return err
	}
	for _, grant := range []struct {
		access, body string
		status       int
		probe        driveCase
	}{
		{"rw", "peer fixture", 200, probe},
		{"ro", "permission denied\n", 403, driveCase{method: http.MethodPut, path: drivePeerPrefix + "/docs/absent/denied", body: "denied"}},
	} {
		r.t.control.SetGlobalAppCaps(tailcfg.PeerCapMap{
			peercap.Taildrive:       {tailcfg.RawMessage(fmt.Sprintf(`{"shares":["*"],"access":%q}`, grant.access))},
			peercap.TaildriveSharer: nil,
		})
		if err := driveWaitPeer(r, host, grant.probe, grant.status, grant.body); err != nil {
			return err
		}
		r.record("drive "+grant.access+" grant", fmt.Sprint(grant.status))
		if grant.access == "rw" {
			if err := drivePeerDAV(r, host); err != nil {
				return err
			}
			if err := driveAccessor(r); err != nil {
				return err
			}
		} else if err := drivePeerReadOnly(r, host); err != nil {
			return err
		}
	}
	if err := driveWaitPeer(r, host, probe, 200, "peer fixture"); err != nil {
		return err
	}
	return driveUserspace(r)
}

func drivePeerError(r scenarioRun, host string, tc driveCase, body string, nosniff bool) error {
	res, err := drivePeerRequest(r.ctx, r.nodes[1], host, tc)
	if err != nil {
		return err
	}
	if res.Status != tc.code || res.Body != body || res.Nosniff != nosniff {
		return fail("drive %s: got %d %q (nosniff %t), want %d %q (nosniff %t)",
			tc.name, res.Status, res.Body, res.Nosniff, tc.code, body, nosniff)
	}
	r.record("drive PeerAPI "+tc.name, fmt.Sprint(res.Status))
	return nil
}

func drivePeerHidden(r scenarioRun, host string) error {
	r.t.control.SetGlobalAppCaps(tailcfg.PeerCapMap{
		peercap.Taildrive:       {tailcfg.RawMessage(`{"shares":["other"],"access":"rw"}`)},
		peercap.TaildriveSharer: nil,
	})
	tc := driveCase{name: "hidden write", method: "DELETE", path: drivePeerPrefix + "/docs/hello.txt", code: 404}
	if err := driveWaitPeer(r, host, tc, tc.code, "not found\n"); err != nil {
		return err
	}
	if err := drivePeerError(r, host, tc, "not found\n", true); err != nil {
		return err
	}
	for _, path := range []string{"/docs/hello.txt", "/other/../docs/hello.txt", "/other%2F..%2Fdocs/hello.txt"} {
		tc = driveCase{name: "hidden read " + path, method: "GET", path: drivePeerPrefix + path, code: 404}
		if err := drivePeerError(r, host, tc, "", false); err != nil {
			return err
		}
	}
	return nil
}

func drivePeerReadOnly(r scenarioRun, host string) error {
	const file = drivePeerPrefix + "/docs/hello.txt"
	for _, method := range []string{"MOVE", "LOCK", "PROPPATCH"} {
		tc := driveCase{name: "read-only " + method, method: method, path: file, code: 403}
		if err := drivePeerError(r, host, tc, "permission denied\n", true); err != nil {
			return err
		}
	}
	return nil
}

func drivePeerWritableErrors(r scenarioRun, host string) error {
	const file = drivePeerPrefix + "/docs/hello.txt"
	missing := driveCase{name: "missing share write", method: "PUT", path: drivePeerPrefix + "/missing/file", code: 404}
	if err := drivePeerError(r, host, missing, "", false); err != nil {
		return err
	}
	missing = driveCase{name: "missing virtual share", method: "PROPFIND",
		path: drivePeerPrefix + "/missing", code: 404, header: driveHeader("Depth", "0")}
	if err := drivePeerError(r, host, missing, "Not Found", false); err != nil {
		return err
	}
	depth := driveCase{name: "invalid DAV Depth", method: "PROPFIND",
		path: drivePeerPrefix + "/", code: 400, header: driveHeader("Depth", "2")}
	if err := drivePeerError(r, host, depth, "Bad Request", false); err != nil {
		return err
	}
	expect := driveCase{name: "unsupported Expect", method: "GET", path: file, code: 417,
		header: driveHeader("Expect", "unsupported")}
	if err := drivePeerError(r, host, expect, "", false); err != nil {
		return err
	}
	move := driveCase{name: "cross-share Destination", method: "MOVE", path: file, code: 400,
		header: driveHeader("Destination", "http://"+host+"/other/file")}
	return drivePeerError(r, host, move, "Destination across shares is not supported\n", true)
}

func writeDrivePeerFixture(dir string) error {
	name := filepath.Join(dir, "hello.txt")
	if err := os.WriteFile(name, []byte("peer fixture"), 0o644); err != nil {
		return err
	}
	return os.Chown(name, driveOwnerUID, driveOwnerUID)
}

func driveWaitPeer(r scenarioRun, host string, tc driveCase, status int, body string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	var last drivePeerResponse
	var requestErr error
	err := sys.WaitFor(ctx, func() (bool, error) {
		last, requestErr = drivePeerRequest(ctx, r.nodes[1], host, tc)
		return requestErr == nil && last.Status == status && last.Body == body, nil
	})
	if err != nil {
		return fail("drive %s %s: got %d %q (%v), want %d %q", tc.method, tc.path,
			last.Status, last.Body, requestErr, status, body)
	}
	return nil
}

func drivePeerDAV(r scenarioRun, host string) error {
	const docs = drivePeerPrefix + "/docs"
	payload := strings.Repeat("streamed data\n", 8192)
	var lock string
	for _, tc := range []driveCase{
		{name: "root PROPFIND", method: "PROPFIND", path: drivePeerPrefix + "/", code: 207,
			header: driveHeader("Depth", "1")},
		{name: "share PROPFIND", method: "PROPFIND", path: docs, code: 207,
			header: driveHeader("Depth", "0")},
		{name: "encoded GET", method: "GET", path: docs + "/%68ello.txt?ignored=1", code: 200},
		{name: "PUT", method: "PUT", path: docs + "/new", body: payload, code: 201, chunked: true},
		{name: "PROPFIND", method: "PROPFIND", path: docs + "/new", code: 207,
			header: driveHeader("Depth", "0")},
		{name: "PROPPATCH", method: "PROPPATCH", path: docs + "/new", code: 207,
			body: `<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:getlastmodified/></D:prop></D:set></D:propertyupdate>`},
		{name: "LOCK", method: "LOCK", path: docs + "/new", code: 200, body: driveLockInfo},
		{name: "MOVE", method: "MOVE", path: docs + "/new", code: 201,
			header: http.Header{"Destination": {"http://" + host + "/docs/moved"}, "If": {"<http://" + host + docs + "/new> (<{lock}>)"}}},
		{name: "streamed GET", method: "GET", path: docs + "/moved", code: 200},
		{name: "unknown share", method: "GET", path: drivePeerPrefix + "/missing/no-file", code: 404},
	} {
		if tc.name == "MOVE" {
			tc.header.Set("If", strings.ReplaceAll(tc.header.Get("If"), "<{lock}>", lock))
		}
		res, err := drivePeerRequest(r.ctx, r.nodes[1], host, tc)
		if err != nil {
			return err
		}
		if res.Status != tc.code {
			return fail("drive %s: got %d %q, want %d", tc.name, res.Status, res.Body, tc.code)
		}
		switch tc.name {
		case "encoded GET":
			if res.Body != "peer fixture" {
				return fail("drive encoded GET returned %q", res.Body)
			}
		case "root PROPFIND", "share PROPFIND":
			if !strings.Contains(res.Body, "<D:href>/docs/</D:href>") {
				return fail("drive %s did not show the virtual share: %s", tc.name, res.Body)
			}
		case "PROPFIND", "LOCK":
			if !strings.Contains(res.Body, "<D:href>/docs/new</D:href>") {
				return fail("drive %s did not rewrite href: %s", tc.name, res.Body)
			}
			if tc.name == "LOCK" {
				lock = res.Lock
				if lock == "" {
					return fail("drive LOCK supplied no token")
				}
			}
		case "PROPPATCH":
			if !strings.Contains(res.Body, "<D:href>/new</D:href>") {
				return fail("drive PROPPATCH changed the share-relative href: %s", res.Body)
			}
		case "streamed GET":
			if res.Body != payload {
				return fail("drive GET got %d bytes, want %d", len(res.Body), len(payload))
			}
		case "unknown share":
			if res.Body != "" || res.Nosniff {
				return fail("drive unknown share returned %q (nosniff %t)", res.Body, res.Nosniff)
			}
		}
		r.record("drive PeerAPI "+tc.name, fmt.Sprint(res.Status))
	}
	return drivePeerWritableErrors(r, host)
}
