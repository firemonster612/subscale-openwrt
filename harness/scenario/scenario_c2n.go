// Control-to-node requests: testcontrol sends node0 PingRequests of every type and
// c2n HTTP requests to each handler, and records what comes back.

package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"tailscale.com/health"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "c2n", nodes: 2, setup: c2nSetup, prepareNode: c2nPostureSetup,
		run: bodyRun(c2nScenario)})
}

func c2nSetup(r *scenarioRun) error {
	r.nodeEnv = append(r.nodeEnv, "TS_DEBUG_ACME_DIRECTORY_URL=https://acme.test/directory")
	return sshPolicySetup(r)
}

type c2nCase struct {
	name, method, target, form, body string
	host, timeout                    string
	chunked                          bool
}

var c2nCases = []c2nCase{
	{name: "echo", method: "POST", target: "/echo", body: "hello"},
	{name: "echo-empty", method: "GET", target: "/echo"},
	{name: "echo-html", method: "POST", target: "/echo?x=1", body: "  <html><body>hi</body></html>"},
	{name: "echo-binary", method: "PUT", target: "/echo", body: "\x00\x01\x02\xff"},
	{name: "echo-chunked", method: "POST", target: "/echo", body: "chunked body", chunked: true},
	{name: "unknown-path", method: "GET", target: "/no/such/handler"},
	{name: "update", method: "GET", target: "/update"},
	{name: "update-disabled", method: "POST", target: "/update"},
	{name: "bad-method", method: "GET", target: "/netfilter-kind"},
	{name: "tls-cert-status-post", method: "POST", target: "/tls-cert-status"},
	{name: "tls-cert-status-no-domain", method: "GET", target: "/tls-cert-status"},
	{name: "tls-cert-status", method: "GET", target: "/tls-cert-status?domain=node0.example.com"},
	{name: "tls-cert-status-rsa", method: "GET", target: "/tls-cert-status?domain=rsa.example.com"},
	{name: "tls-cert-status-expired", method: "GET", target: "/tls-cert-status?domain=expired.example.com"},
	{name: "debug-netmap", method: "GET", target: "/debug/netmap"},
	{name: "debug-netmap-method", method: "PUT", target: "/debug/netmap"},
	{name: "debug-netmap-options", method: "POST", target: "/debug/netmap", body: `{
		"candidate":{"Node":{"ID":42,"Name":"candidate.tail.test.","User":99},"Domain":"candidate.test"},
		"omitFields":["Peers","NodeKey","MachineKey","PacketFilter","PacketFilterRules"]
	}`},
	{name: "debug-netmap-large", method: "POST", target: "/debug/netmap", body: `{"candidate":{` + strings.Repeat(" ", 12*1024) + `
        "Node":{"ID":42,"Name":"candidate.tail.test.","User":10},
        "Peers":[{"ID":43,"Name":"peer.tail.test.","User":2}],
        "UserProfiles":[{"ID":2,"LoginName":"two"},{"ID":10,"LoginName":"ten"}],
        "Health":["legacy check", "another check"], "Domain":"candidate.test"},
        "omitFields":["NodeKey","MachineKey","PacketFilter","PacketFilterRules"]}`},
	{name: "debug-prefs", method: "GET", target: "/debug/prefs"},
	{name: "debug-health", method: "GET", target: "/debug/health"},
	{name: "debug-metrics", method: "GET", target: "/debug/metrics"},
	{name: "debug-goroutines", method: "GET", target: "/debug/goroutines"},
	{name: "debug-heap", method: "GET", target: "/debug/pprof/heap"},
	{name: "debug-allocs", method: "GET", target: "/debug/pprof/allocs"},
	{name: "debug-logheap", method: "GET", target: "/debug/logheap"},
	{name: "wol-get", method: "GET", target: "/wol"},
	{name: "wol-empty", method: "POST", target: "/wol"},
	{name: "wol-bad-mac", method: "POST", target: "/wol", form: "mac=not-a-mac"},
	{name: "wol", method: "POST", target: "/wol?mac=02:00:00:00:00:02", form: "mac=02:00:00:00:00:01"},
	{name: "debug-component-logging", method: "POST", target: "/debug/component-logging",
		form: "component=nope&secs=5"},
	{name: "sockstats", method: "POST", target: "/sockstats"},
	{name: "ssh-usernames", method: "GET", target: "/ssh/usernames"},
	{name: "netfilter-kind", method: "POST", target: "/netfilter-kind", form: "kind=nftables"},
	{name: "debug-prefs-after", method: "GET", target: "/debug/prefs"},
	{name: "debug-tka-log-unlocked", method: "GET", target: "/debug/tka/log"},
}

// After RunSSH is set: hints from the operator and /etc/passwd.
var c2nSSHCases = []c2nCase{
	{name: "ssh-usernames-run", method: "GET", target: "/ssh/usernames"},
	{name: "ssh-usernames-max", method: "POST", target: "/ssh/usernames", body: `{"Max":2,"Exclude":{"root":true,"bin":false}}`},
}

func c2nScenario(r scenarioRun) error {
	nodes := r.nodes
	var keys [2]key.NodePublic
	for i, n := range nodes {
		var err error
		keys[i], err = n.nodeKey(r.ctx)
		if err != nil {
			return err
		}
	}
	r.t.control.EnablePingSink()
	replied, err := c2nRequests(r, nodes[0], keys[0])
	if err != nil {
		return err
	}
	if replied {
		if err := c2nManaged(r, nodes[0], keys[0]); err != nil {
			return err
		}
	}
	if err := c2nPlainPings(r, keys[0]); err != nil {
		return err
	}
	peer := r.t.control.Node(keys[1]).Addresses[0].Addr()
	for i, p := range []struct {
		name, types string
		ip          netip.Addr
		replies     int
		// direct waits for a direct path first: a disco ping reports whichever path exists.
		direct bool
		// repeat sends the same request again, which the node must not answer.
		repeat bool
	}{
		{name: "head", replies: 1},
		{name: "tsmp", types: "TSMP", ip: peer, replies: 1, repeat: true},
		{name: "disco", types: "disco", ip: peer, replies: 1, direct: true},
		{name: "icmp", types: "ICMP", ip: peer, replies: 1},
		{name: "tsmp-disco", types: "TSMP,disco", ip: peer, replies: 2},
		{name: "no-peer", types: "disco", ip: netip.MustParseAddr("100.100.100.100"), replies: 1},
		{name: "unsupported", types: "bogus", ip: peer},
		{name: "no-ip", types: "TSMP"},
		{name: "peerapi", types: "peerapi", ip: peer, replies: 1},
		{name: "peerapi-self", types: "peerapi", ip: r.t.control.Node(keys[0]).Addresses[0].Addr(), replies: 1},
	} {
		token := fmt.Sprintf("ping%d", i)
		url := "https://unused/ping-sink/" + token
		if p.direct {
			if err := pingUntilDirect(r.ctx, nodes[0], peer.String()); err != nil {
				return err
			}
		}
		sink := r.t.control.PingSink(token)
		pr := &tailcfg.PingRequest{URL: url, URLIsNoise: true, Types: p.types, IP: p.ip}
		got, err := c2nPing(r.ctx, r.t.control, keys[0], pr, sink, p.replies)
		if err != nil {
			return fmt.Errorf("ping %s: %v", p.name, err)
		}
		r.record("ping."+p.name, got)
		if p.repeat {
			// The same URL again is not unique, so the node does not answer it.
			again, err := c2nPing(r.ctx, r.t.control, keys[0], pr, sink, 0)
			if err != nil {
				return fmt.Errorf("ping %s again: %v", p.name, err)
			}
			r.record("ping."+p.name+"-repeat", again)
		}
	}
	stdout, _, code, err := nodes[0].cli(r.ctx, "ping", "--peerapi", "-c", "1", peer.String())
	if err != nil {
		return err
	}
	r.record("node0.ping-peerapi", cliOutput{Exit: code,
		Stdout: c2nLatency.ReplaceAllString(strings.TrimSpace(stdout), " in <latency>")})
	if !replied {
		return nil
	}
	if err := c2nLockLog(r, nodes[0], keys); err != nil {
		return err
	}
	return c2nHealthWarning(r, nodes[0], keys[0])
}

func c2nHealthWarning(r scenarioRun, n *node, k key.NodePublic) error {
	if err := sys.Sysctl(r.ctx, n.netns(), "net.ipv4.ip_forward=0"); err != nil {
		return err
	}
	if _, err := n.patchPrefs(r.ctx, `{"AdvertiseRoutesSet":true,"AdvertiseRoutes":["192.0.2.0/24"]}`); err != nil {
		return err
	}
	out, err := c2nSend(r.ctx, r.t, k, c2nCase{method: "GET", target: "/debug/health"})
	if err != nil {
		return err
	}
	body := out["body"].(string)
	var state health.State
	if err := json.Unmarshal([]byte(body), &state); err != nil {
		return fmt.Errorf("decode /debug/health: %w", err)
	}
	warning := state.Warnings["ip-forwarding-off"]
	if len(state.Warnings) != 1 || warning.BrokenSince == nil {
		return fmt.Errorf("expected one forwarding warning with BrokenSince, got %s", body)
	}
	etag := warning.ETag
	warning.ETag = ""
	fields, err := json.Marshal(warning)
	if err != nil {
		return err
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(append(fields, '\n'))); etag != want {
		return fmt.Errorf("/debug/health ETag = %q, want %q", etag, want)
	}
	warning.BrokenSince = nil
	out["body"] = health.State{Warnings: map[health.WarnableCode]health.UnhealthyState{warning.WarnableCode: warning}}
	r.record("c2n.debug-health-warning", out)
	return nil
}

// Ordinary HTTP uses the control listener's public HTTP endpoint. The sink also
// sees Noise requests to that path, so a misrouted reply fails this check.
func c2nPlainPings(r scenarioRun, k key.NodePublic) error {
	for _, p := range []struct {
		name, types, reply string
		ip                 netip.Addr
	}{
		{"head-plain", "", `HEAD ""`, netip.Addr{}},
		{"post-plain", "disco", `POST {"Err":"no matching peer","IP":"100.100.100.100","Type":"disco"}`, netip.MustParseAddr("100.100.100.100")},
	} {
		want := []string{p.reply}
		pr := &tailcfg.PingRequest{URL: r.t.url + "/ping-sink/" + p.name, Types: p.types, IP: p.ip}
		got, err := c2nPing(r.ctx, r.t.control, k, pr, r.t.control.PingSink(p.name), len(want))
		if err != nil {
			return fmt.Errorf("ping %s: %w", p.name, err)
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("ping %s: got %q, want %q", p.name, got, want)
		}
		r.record("ping."+p.name, "pass")
	}
	return nil
}

// c2nLockLog asks node0 for its tailnet lock log once control has locked the tailnet with
// both nodes signed. Lock keys, hashes and signatures are normalized as in lock-cli.
func c2nLockLog(r scenarioRun, n *node, keys [2]key.NodePublic) error {
	head, err := r.t.control.LockTailnet(keys[0], keys[1])
	if err != nil {
		return err
	}
	if err := awaitLockHead(r.ctx, []*node{n}, head); err != nil {
		return err
	}
	l := &lockNormalizer{}
	l.label("aum", head.String())
	out, err := c2nSend(r.ctx, r.t, keys[0], c2nCase{method: "GET", target: "/debug/tka/log?limit=5"})
	if err != nil {
		return fmt.Errorf("c2n debug-tka-log: %v", err)
	}
	out["body"] = l.text(out["body"].(string))
	r.record("c2n.debug-tka-log-locked", out)
	return nil
}

var c2nLatency = regexp.MustCompile(` in [0-9.]+[a-zµ]*s$`)

// c2nRequests sends every c2n case and reports whether the node answered. A build without
// c2n never answers: the first case records that and the rest are skipped.
func c2nRequests(r scenarioRun, n *node, k key.NodePublic) (bool, error) {
	for i, c := range append(c2nCases, c2nSSHCases...) {
		if c.name == c2nSSHCases[0].name {
			if _, err := n.patchPrefs(r.ctx,
				`{"RunSSH":true,"RunSSHSet":true,"OperatorUser":"daemon","OperatorUserSet":true}`); err != nil {
				return true, fmt.Errorf("patch RunSSH: %w", err)
			}
		}
		if c.name == "tls-cert-status-rsa" {
			if err := c2nRSACertificate(n.dir, "rsa.example.com"); err != nil {
				return true, err
			}
		}
		if c.name == "tls-cert-status-expired" {
			if err := c2nExpiredCertificate(n.dir, "expired.example.com"); err != nil {
				return true, err
			}
		}
		if c.name == "wol" {
			if err := refreshWoLInterfaces(r.ctx, n); err != nil {
				return true, fmt.Errorf("refresh interfaces for WoL: %w", err)
			}
		}
		out, err := c2nSend(r.ctx, r.t, k, c)
		if i == 0 && errors.Is(err, context.DeadlineExceeded) {
			r.record("c2n."+c.name, "no reply")
			return false, nil
		}
		if err != nil {
			return true, fmt.Errorf("c2n %s: %v", c.name, err)
		}
		if strings.HasPrefix(c.name, "debug-netmap") && out["status"] == 200 {
			raw := out["body"].(string)
			if c.name == "debug-netmap-large" {
				ten, two := strings.Index(raw, `"10":`), strings.Index(raw, `"2":`)
				if ten < 0 || two <= ten {
					return true, fmt.Errorf("c2n %s: user profiles out of order", c.name)
				}
			}
			body, err := c2nNormalizeNetmap(raw)
			if err != nil {
				return true, fmt.Errorf("c2n %s: %w", c.name, err)
			}
			out["body"] = body
		}
		if err := c2nNormalizeDiagnostics(n, c.name, out); err != nil {
			return true, fmt.Errorf("c2n %s: %w", c.name, err)
		}
		r.record("c2n."+c.name, out)
	}
	return true, nil
}

func c2nSend(ctx context.Context, t *topology, node key.NodePublic, c c2nCase) (map[string]any, error) {
	body := c.body
	if c.form != "" {
		body = c.form
	}
	req, err := http.NewRequest(c.method, "http://unused"+c.target, nil)
	if err != nil {
		return nil, err
	}
	if c.host != "" {
		req.Host = c.host
	}
	if body != "" {
		req.Body = io.NopCloser(strings.NewReader(body))
		if !c.chunked {
			req.ContentLength = int64(len(body))
		}
	}
	if c.timeout != "" {
		req.Header.Set("C2n-Handler-Timeout", c.timeout)
	}
	if c.form != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := t.control.NodeRoundTripper(node).RoundTrip(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	return c2nNormalize(res, t.url)
}

// c2nNormalize keeps the status, every header and the body, with the per-run control
// URL replaced.
func c2nNormalize(res *http.Response, controlURL string) (map[string]any, error) {
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fmt.Errorf("read c2n response: %w", err)
	}
	headers := []string{}
	for k, v := range res.Header {
		headers = append(headers, k+": "+strings.Join(v, ","))
	}
	sort.Strings(headers)
	return map[string]any{
		"status":  res.StatusCode,
		"headers": headers,
		"body":    strings.ReplaceAll(string(body), controlURL, "CONTROL"),
	}, nil
}

// c2nPing sends pr and collects want replies, then waits briefly for any extra one.
func c2nPing(ctx context.Context, control *testcontrol.Server, node key.NodePublic, pr *tailcfg.PingRequest,
	sink <-chan testcontrol.PingReply, want int) ([]string, error) {
	if !control.AddPingRequest(node, pr) {
		return nil, fmt.Errorf("node not connected")
	}
	var got []string
	timeout := time.After(15 * time.Second)
	for len(got) < want {
		select {
		case r := <-sink:
			got = append(got, c2nPingReply(r, pr.URLIsNoise))
		case <-timeout:
			return append(got, "timeout"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case r := <-sink:
		got = append(got, "extra "+c2nPingReply(r, pr.URLIsNoise))
	case <-time.After(2 * time.Second):
	}
	sort.Strings(got)
	return got, nil
}

// c2nPingReply is the method and the PingResponse without its timing and path fields.
func c2nPingReply(r testcontrol.PingReply, noise bool) string {
	if r.Noise != noise {
		return "reply used the wrong transport"
	}
	if !noise && (r.Header.Get("User-Agent") != "Go-http-client/1.1" ||
		r.Header.Get("Accept-Encoding") != "" || r.Header.Get("Content-Type") != "" ||
		r.ContentLength != int64(len(r.Body))) {
		return fmt.Sprintf("wrong HTTP request headers: %v, length %d", r.Header, r.ContentLength)
	}
	var res map[string]any
	if len(bytes.TrimSpace(r.Body)) == 0 || json.Unmarshal(r.Body, &res) != nil {
		return fmt.Sprintf("%s %q", r.Method, r.Body)
	}
	for _, k := range []string{"LatencySeconds", "Endpoint", "DERPRegionID", "DERPRegionCode"} {
		if _, ok := res[k]; ok {
			res[k] = "set"
		}
	}
	text, _ := json.Marshal(res)
	return r.Method + " " + string(text)
}
