// Exercise the local Taildrive namespace through Quad100 and its PeerAPI hop.

package scenario

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"subscale/harness/sys"
)

const (
	driveQuad100    = "100.100.100.100:8080"
	driveTailnet    = "/fake-control.example.net"
	driveSharer     = driveTailnet + "/node0"
	driveAccessDocs = driveSharer + "/docs"
)

func driveWaitDiscovery(r scenarioRun, visible bool) error {
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	list := driveCase{method: "PROPFIND", path: driveTailnet, header: driveHeader("Depth", "1")}
	var res drivePeerResponse
	var requestErr error
	err := sys.WaitFor(ctx, func() (bool, error) {
		res, requestErr = drivePeerRequest(ctx, r.nodes[1], driveQuad100, list)
		return requestErr == nil && res.Status == 207 && driveHasHref(res.Body, driveSharer+"/") == visible, nil
	})
	if err != nil {
		return fail("Quad100 discovery, want visible=%t: %d %q (%v)", visible, res.Status, res.Body, requestErr)
	}
	return nil
}

func driveAccessor(r scenarioRun) error {
	if err := driveWaitDiscovery(r, true); err != nil {
		return err
	}
	list := driveCase{method: "PROPFIND", path: driveTailnet, header: driveHeader("Depth", "1")}
	noAccess, err := drivePeerRequest(r.ctx, r.nodes[0], driveQuad100, list)
	if err != nil || !noAccess.Closed {
		return fail("Quad100 without drive:access: %+v (%v), want connection closed", noAccess, err)
	}
	r.record("Quad100 without drive:access", "closed")

	if err := driveVirtualProperties(r); err != nil {
		return err
	}
	if err := driveVirtualCopyMove(r); err != nil {
		return err
	}

	var lock string
	payload := strings.Repeat("Quad100 upload\n", 8192)
	for _, step := range []struct {
		driveCase
		href string
	}{
		{driveCase{name: "root", method: "PROPFIND", path: "/", code: 207,
			header: driveHeader("Depth", "1")}, driveTailnet + "/"},
		{driveCase{name: "tailnet", method: "PROPFIND", path: driveTailnet, code: 207,
			header: driveHeader("Depth", "1")}, driveSharer + "/"},
		{driveCase{name: "peer", method: "PROPFIND", path: driveSharer, code: 207,
			header: driveHeader("Depth", "1")}, driveAccessDocs + "/"},
		{driveCase{name: "GET", method: "GET", path: driveAccessDocs + "/%68ello.txt", code: 200,
			header: driveHeader("Accept-Encoding", "gzip, deflate")}, ""},
		{driveCase{name: "PUT", method: "PUT", path: driveAccessDocs + "/upload", body: payload, code: 201,
			chunked: true}, ""},
		{driveCase{name: "LOCK", method: "LOCK", path: driveAccessDocs + "/upload", body: driveLockInfo, code: 200}, driveAccessDocs + "/upload"},
		{driveCase{name: "MOVE", method: "MOVE", path: driveAccessDocs + "/upload", code: 201}, ""},
		{driveCase{name: "moved GET", method: "GET", path: driveAccessDocs + "/result", code: 200}, ""},
	} {
		tc := step.driveCase
		if tc.name == "MOVE" {
			tc.header = http.Header{
				"Destination": {"http://" + driveQuad100 + driveAccessDocs + "/result"},
				"If":          {"<http://" + driveQuad100 + tc.path + "> (" + lock + ")"},
			}
		}
		res, err := drivePeerRequest(r.ctx, r.nodes[1], driveQuad100, tc)
		if err != nil || res.Status != tc.code {
			return fail("Quad100 %s: got %d %q (%v), want %d", tc.name, res.Status, res.Body, err, tc.code)
		}
		if step.href != "" && !driveHasHref(res.Body, step.href) {
			return fail("Quad100 %s: missing href %q in %s", tc.name, step.href, res.Body)
		}
		switch tc.name {
		case "GET":
			if res.Body != "peer fixture" {
				return fail("Quad100 GET: %q", res.Body)
			}
			if !strings.Contains(res.CSP, "script-src 'none'") || res.Frame != "DENY" || !res.Nosniff {
				return fail("Quad100 browser GET security headers: CSP %q, frame %q, nosniff %t",
					res.CSP, res.Frame, res.Nosniff)
			}
		case "LOCK":
			lock = res.Lock
			if lock == "" {
				return fail("Quad100 LOCK supplied no token")
			}
		case "moved GET":
			if res.Body != payload {
				return fail("Quad100 moved GET returned %d bytes, wanted intact %d bytes", len(res.Body), len(payload))
			}
		}
		r.record("Quad100 "+tc.name, fmt.Sprint(res.Status))
	}
	return nil
}

func driveVirtualProperties(r scenarioRun) error {
	const patch = `<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:subscale:test"><D:set><D:prop>
<D:displayname>Other</D:displayname><X:color>red</X:color></D:prop></D:set></D:propertyupdate>`
	for _, path := range []string{"/", driveTailnet} {
		tc := driveCase{method: "PROPPATCH", path: path, body: patch}
		res, err := drivePeerRequest(r.ctx, r.nodes[1], driveQuad100, tc)
		if err != nil || res.Status != 207 || !driveHasHref(res.Body, path) ||
			!strings.Contains(res.Body, "HTTP/1.1 403 Forbidden") ||
			!strings.Contains(res.Body, "HTTP/1.1 424 Failed Dependency") ||
			!strings.Contains(res.Body, "cannot-modify-protected-property") {
			return fail("Quad100 PROPPATCH %s: %d %s (%v)", path, res.Status, res.Body, err)
		}
		r.record("Quad100 PROPPATCH "+path, "207 with protected and dependent properties")
	}
	return nil
}

func driveVirtualCopyMove(r scenarioRun) error {
	for _, tc := range []driveCase{
		{name: "COPY without destination", method: "COPY", path: "/", code: 400},
		{name: "MOVE without destination", method: "MOVE", path: driveTailnet, code: 400},
		{name: "COPY to existing directory", method: "COPY", path: "/", code: 412,
			header: http.Header{"Destination": {"http://" + driveQuad100 + driveTailnet}, "Overwrite": {"F"}}},
		{name: "MOVE to existing directory", method: "MOVE", path: driveTailnet, code: 412,
			header: driveHeader("Destination", "/")},
		{name: "MOVE with overwrite", method: "MOVE", path: driveTailnet, code: 403,
			header: http.Header{"Destination": {"/"}, "Overwrite": {"T"}}},
		{name: "COPY to another host", method: "COPY", path: "/", code: 502,
			header: driveHeader("Destination", "http://other.example"+driveTailnet)},
	} {
		res, err := drivePeerRequest(r.ctx, r.nodes[1], driveQuad100, tc)
		if err != nil || res.Status != tc.code {
			return fail("Quad100 %s: %d %q (%v), want %d", tc.name, res.Status, res.Body, err, tc.code)
		}
		r.record("Quad100 "+tc.name, fmt.Sprint(res.Status))
	}
	return nil
}

func driveHasHref(xml, path string) bool {
	return strings.Contains(xml, "<D:href>"+path+"</D:href>")
}

// Verify the userspace loopback path through the daemon's SOCKS listener. Run
// after the TUN comparison, while the same share and grants are still live.
func driveUserspace(r scenarioRun) error {
	client := r.nodes[1]
	if client.impl.daemon != oursImpl {
		return nil
	}
	const proxy = "127.0.0.1:11080"
	client.userspace = true
	client.daemonArgs = []string{"--socks5-server=" + proxy}
	if err := client.restart(r.ctx, client.impl); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	var reply []byte
	var requestErr error
	err := sys.WaitFor(ctx, func() (bool, error) {
		reply, requestErr = sys.InNetns(ctx, client.netns(), "curl", "--fail", "--silent",
			"--show-error", "--max-time", "3", "--socks5", proxy,
			"http://"+driveQuad100+driveAccessDocs+"/hello.txt").CombinedOutput()
		return requestErr == nil && string(reply) == "peer fixture", nil
	})
	if err != nil {
		return fail("userspace Quad100 GET: %s (%v): %v", reply, requestErr, err)
	}
	return nil
}
