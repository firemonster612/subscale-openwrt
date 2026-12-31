// Compare serve and funnel CLI output, exit codes and resulting ServeConfig.

package scenario

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "serve-cli", nodes: 1, setup: serveCLISetup, run: bodyRun(serveCommands)})
}

// serveCLISetup grants the HTTPS and Funnel capabilities on every new map stream.
func serveCLISetup(r *scenarioRun) error {
	if err := magicDNSSetup(r); err != nil {
		return err
	}
	r.t.control.ModifyFirstMapResponse = func(res *tailcfg.MapResponse, req *tailcfg.MapRequest) {
		caps := res.Node.CapMap
		if caps == nil {
			caps = tailcfg.NodeCapMap{}
		}
		caps["https"] = nil
		caps["funnel"] = nil
		caps["https://tailscale.com/cap/funnel-ports?ports=443,8443,10000"] = nil
		r.t.control.SetNodeCapMap(req.NodeKey, caps)
		res.Node.CapMap = caps
	}
	return nil
}

func serveCommands(r scenarioRun) error {
	n := r.nodes[0]
	s := newServeClient(r, n)
	defer s.client.transport.CloseIdleConnections()
	file := filepath.Join(n.dir, "serve-file")
	if err := os.WriteFile(file, []byte("file contents\n"), 0o600); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"serve", "status"},
		{"serve", "status", "--json"},
		{"serve", "--bg", "--http=8081", "3000"},
		{"serve", "status"},
		{"serve", "status", "--json"},
		{"serve", "--http=8081", "off"},
		{"serve", "reset"},
		{"serve", "--bg", "3000"},
		{"serve", "status"},
		{"serve", "--set-path=foo", "off"},
		{"serve", "--bg", "--set-path=foo", "text:hello world"},
		{"serve", "--bg", "--set-path=/foo/", "text:replacement"},
		{"serve", "--bg", "--set-path=/longer-path", "text:abcdefghijklmnopqrstuvwxyz"},
		{"serve", "status"},
		{"serve", "--yes", "off"},
		{"serve", "--bg", "--http=80", "localhost:03000"},
		{"serve", "status"},
		{"serve", "reset"},
		{"serve", "--bg", "http://localhost:3000/foo?x=1"},
		{"serve", "--bg", "https+insecure://127.0.0.1:8443"},
		{"serve", "--bg", "unix:/run/backend.sock"},
		{"serve", "--bg", "--accept-app-caps=example.org/read,example.org/write", "3000"},
		{"serve", "--bg", "--set-path=/file", file},
		{"serve", "--bg", "--set-path=/directory", n.dir},
		{"serve", "status"},
		{"serve", "status", "--json"},
		{"serve", "reset"},
		{"serve", "--bg", "--tcp=2222", "tcp://localhost:22"},
		{"serve", "status"},
		{"serve", "--tcp=2222", "off"},
		{"serve", "--bg", "--tls-terminated-tcp=443", "--proxy-protocol=2", "22"},
		{"serve", "status"},
		{"serve", "--tls-terminated-tcp=443", "off"},
		{"serve", "--bg", "--tcp=2222", "--proxy-protocol=1", "127.0.0.1:22"},
		{"serve", "--tcp=2222", "off"},
		{"serve", "--bg", "--tcp=2222", "unix:/run/backend.sock"},
		{"serve", "--tcp=2222", "off"},
		{"funnel", "--bg", "3000"},
		{"funnel", "status"},
		{"funnel", "status", "--json"},
		{"funnel", "off"},
		{"funnel", "--bg", "--https=8443", "3000"},
		{"funnel", "reset"},
		{"funnel", "--bg", "--tcp=443", "22"},
		{"funnel", "status"},
		{"funnel", "--tcp=443", "off"},
		{"funnel", "status"},
		{"funnel", "reset"},
		{"serve", "https", "/", "3000"},
		{"serve", "http:8080", "/foo", "text:hello world"},
		{"serve", "tcp:2222", "tcp://localhost:22"},
		{"serve", "tls-terminated-tcp:443", "localhost:22", "off"},
		{"funnel", "443", "on"},
		{"funnel", "443", "off"},
		{"serve", "--bg", "--http=80", "--https=443", "3000"},
		{"serve", "--bg", "--http=65536", "3000"},
		{"serve", "--bg", "--set-path=/a/../b", "3000"},
		{"serve", "--bg", "--set-path=/a/\"b/..", "3000"},
		{"serve", "--bg", "--proxy-protocol=1", "3000"},
		{"serve", "--bg", "--tcp=2222", "--proxy-protocol=3", "22"},
		{"serve", "--bg", "--tcp=2222", "--proxy-protocol=1", "unix:/run/backend.sock"},
		{"serve", "--bg", "--tcp=2222", "--set-path=/foo", "22"},
		{"serve", "--bg", "text:"},
		{"serve", "--bg", "localhost"},
		{"serve", "--bg", "ftp://localhost:22"},
		{"serve", "--bg", "h2c://localhost:3000"},
		{"serve", "--bg", "http://192.0.2.1:3000"},
		{"serve", "--bg", "--service=bad", "3000"},
		{"serve", "--bg", "--accept-app-caps=bad", "3000"},
		{"serve", "--bg", "--service=svc:example", "3000"},
		{"serve", "--bg=false", "--service=svc:example", "3000"},
		{"serve", "--tun"},
		{"serve", "advertise", "svc:example"},
		{"serve", "drain", "svc:example"},
		{"serve", "clear", "svc:absent"},
		{"serve", "get-config"},
		{"serve", "get-config", "--all"},
		{"serve", "get-config", "--service=svc:example"},
		{"serve", "get-config", "--all", "--service=svc:example"},
		{"serve", "set-config"},
	} {
		if err := serveCLICommand(r.ctx, s, args); err != nil {
			return err
		}
	}
	if err := serveCLIFiles(r.ctx, s); err != nil {
		return err
	}
	return serveCLIForeground(r.ctx, s)
}

func serveCLICommand(ctx context.Context, s *serveClient, args []string) error {
	n := s.node
	stdout, stderr, code, err := n.cli(ctx, args...)
	if err != nil {
		return err
	}
	// The reference's JSON decoder words each error with "cannot" or "unable to", picked at
	// random once per process (go-json-experiment's errorModalVerb).
	stderr = strings.ReplaceAll(stderr, "json: unable to ", "json: cannot ")
	s.record("serve.cli", map[string]any{"args": args, "stdout": stdout, "stderr": stderr, "code": code})
	code, body, _, err := s.request(ctx, "GET", "", "")
	if err != nil || code != 200 {
		return fail("serve config: %d %s %v", code, body, err)
	}
	s.record("serve.config", json.RawMessage(body))
	_, prefs, err := n.localAPIRequest(ctx, "GET", "/localapi/v0/prefs", "")
	if err != nil {
		return err
	}
	var state struct{ AdvertiseServices []string }
	if err := json.Unmarshal([]byte(prefs), &state); err != nil {
		return err
	}
	s.record("serve.advertised", state.AdvertiseServices)
	return nil
}
