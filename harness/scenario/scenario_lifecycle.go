// Compare lifecycle and policy requests through the real CLI and LocalAPI.

package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() { register(scenarioDef{name: "lifecycle", nodes: 1, run: idleRun(lifecycle)}) }

func lifecycle(r scenarioRun) error {
	n := r.nodes[0]
	r.t.control.EnableLifecycleRoutes()
	for _, req := range []struct{ method, path, body string }{
		{"POST", "reload-config", ""}, {"GET", "reload-config", ""},
		{"POST", "shutdown", ""}, {"GET", "shutdown", ""},
		{"GET", "disconnect-control", ""}, {"GET", "set-expiry-sooner", ""},
		{"POST", "set-expiry-sooner", ""}, {"POST", "set-expiry-sooner?expiry=no", ""},
		{"POST", "id-token?aud=example.com", ""},
		{"GET", "alpha-set-device-attrs", "{}"},
		{"POST", "set-push-device-token", `{}`}, {"POST", "set-push-device-token", `null`},
		{"POST", "handle-push-message", `{}`}, {"POST", "handle-push-message", `null`},
		{"GET", "set-push-device-token", `{}`}, {"GET", "handle-push-message", `{}`},
		{"GET", "policy/", ""}, {"POST", "policy/", ""}, {"PUT", "policy/", ""},
		{"GET", "policy/User", ""}, {"GET", "policy/Profile/User", ""}, {"GET", "policy/not-a-scope", ""},
	} {
		if err := recordAPI(r, n, req.method, req.path, req.body); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"id-token"}, {"id-token", "example.com"},
		{"syspolicy", "list"}, {"syspolicy", "list", "--json"},
		{"syspolicy", "reload"}, {"syspolicy", "reload", "--json"},
		{"debug", "reload-config"}, {"debug", "set-expire"}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	if err := lifecyclePermissions(r, n); err != nil {
		return err
	}
	if out, stderr, code, err := n.cli(r.ctx, n.upArgs(r.t.url, 15*time.Second)...); err != nil || code != 0 {
		return fmt.Errorf("login: %d %s %s %v", code, out, stderr, err)
	}
	for _, req := range []struct{ method, path, body string }{
		{"POST", "id-token", ""}, {"POST", "id-token?aud=example.com", ""},
		{"GET", "id-token?aud=denied", ""}, {"POST", "id-token?aud=%20trimmed%20", ""},
		{"PATCH", "alpha-set-device-attrs", `{}`}, {"POST", "set-expiry-sooner?expiry=2000000000", ""},
		{"POST", "set-udp-gro-forwarding", ""},
	} {
		if err := recordAPI(r, n, req.method, req.path, req.body); err != nil {
			return err
		}
	}
	for _, audience := range []string{"example.com", "denied"} {
		argv := append([]string{"env", "TAILSCALE_USE_WIP_CODE=1"}, n.cliArgv("id-token", audience)...)
		cmd := sys.InNetns(r.ctx, n.netns(), argv...)
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		r.record("id-token.wip", map[string]any{"audience": audience, "success": err == nil, "stdout": out.String(), "stderr": stderr.String()})
	}
	if err := lifecycleAudience(r.ctx, n); err != nil {
		return err
	}
	if err := recordCLI(r, n, "debug", "set-expire", "--in=1h"); err != nil {
		return err
	}
	if err := recordAPI(r, n, "POST", "disconnect-control", ""); err != nil {
		return err
	}
	if err := lifecycleConfig(r, n); err != nil {
		return err
	}
	return lifecyclePolicy(r, n)
}

func lifecycleAudience(ctx context.Context, n *node) error {
	for _, tc := range []struct {
		audience string
		status   int
	}{
		{strings.Repeat("a", 256), 200},
		{strings.Repeat("a", 3072), 200},
		{"%C2%A0denied%C2%A0", 403},
		{"%E3%80%80denied%E2%80%AF", 403},
	} {
		code, body, err := n.localAPIRequest(ctx, "POST", "/localapi/v0/id-token?aud="+tc.audience, "")
		if err != nil || code != tc.status {
			return fmt.Errorf("id-token audience length %d: %d %q: %v", len(tc.audience), code, body, err)
		}
	}
	return nil
}

func lifecyclePermissions(r scenarioRun, n *node) error {
	for _, req := range []struct{ method, path string }{
		{"POST", "shutdown"}, {"GET", "shutdown"}, {"POST", "disconnect-control"},
		{"POST", "reload-config"}, {"POST", "id-token"}, {"POST", "set-expiry-sooner"},
		{"GET", "set-udp-gro-forwarding"}, {"PATCH", "alpha-set-device-attrs"},
		{"POST", "handle-push-message"}, {"POST", "set-push-device-token"}, {"GET", "pprof"},
		{"GET", "policy/"}, {"POST", "policy/"},
	} {
		argv := append([]string{"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", sys.RefBinary("tailscale")},
			n.cliArgs("debug", "localapi", req.method, "/localapi/v0/"+req.path, "{}")...)
		cmd := sys.InNetns(r.ctx, n.netns(), argv...)
		out, _ := cmd.CombinedOutput()
		r.record("lifecycle.permissions", map[string]any{"method": req.method, "path": req.path, "response": string(out)})
	}
	return nil
}

func lifecycleConfig(r scenarioRun, n *node) error {
	n.stop()
	path := filepath.Join(n.dir, "config.json")
	config := func(host string, locked bool) error {
		c := map[string]any{"version": "alpha0", "serverURL": r.t.url, "enabled": true,
			"hostname": host, "acceptDNS": false, "acceptRoutes": false, "netfilterMode": "off", "locked": locked,
			"ServeConfigTemp": json.RawMessage(`{"TCP":{"443":{"HTTPS":true}},"Web":{"ignored:443":{"Handlers":{"/":{"Text":"ignored"}}}}}`)}
		if !locked { // a reload with a key as long as a wrapped one (about 300 bytes) still loads
			c["authKey"] = "tskey-auth-" + strings.Repeat("k", 289)
		}
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		return os.WriteFile(path, b, 0600)
	}
	if err := config("config-node", true); err != nil {
		return err
	}
	n.daemonArgs = []string{"--config=" + path}
	if err := n.start(r.ctx, n.impl); err != nil {
		return err
	}
	if omit, err := n.omits("serve"); err != nil {
		return err
	} else if !omit {
		out, stderr, code, err := n.cli(r.ctx, "serve", "status", "--json")
		if err != nil || code != 0 || strings.TrimSpace(out) != "{}" {
			return fail("ServeConfigTemp applied or serve status failed: %d %q %q: %v", code, out, stderr, err)
		}
		r.record("config.serve-ignored", true)
	}
	for _, args := range [][]string{{"get", "hostname"}, {"set", "--hostname=denied"}, {"debug", "reload-config"}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	if err := config("reloaded-node", false); err != nil {
		return err
	}
	if err := recordAPI(r, n, "POST", "reload-config", ""); err != nil {
		return err
	}
	for _, args := range [][]string{{"get", "hostname"}, {"set", "--hostname=unlocked-node"}, {"get", "hostname"}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	for _, invalid := range []string{
		`{"version":"invalid"}`,
		`{"version":"alpha0","hostname":"invalid","ServeConfigTemp":{"TCP":{"443":{"HTTPS":"true"}}}}`,
		`{"version":"alpha0","hostname":"invalid","ServeConfigTemp":{"TCP":{"443":{"Unknown":true}}}}`,
	} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			return err
		}
		if err := recordAPI(r, n, "POST", "reload-config", ""); err != nil {
			return err
		}
		out, stderr, code, err := n.cli(r.ctx, "get", "hostname")
		if err != nil || code != 0 || strings.TrimSpace(out) != "unlocked-node" {
			return fail("invalid config changed prefs: %d %q %q: %v", code, out, stderr, err)
		}
	}
	r.record("config.invalid-serve-rejected", true)
	n.daemonArgs = nil
	return n.restart(r.ctx, n.impl)
}

func lifecyclePolicy(r scenarioRun, n *node) error {
	omitted, err := n.omits("syspolicy")
	if err != nil {
		return err
	}
	if omitted {
		r.record("syspolicy.omitted", true)
		return nil
	}
	n.stop()
	path := filepath.Join(n.dir, "policy.json")
	policy := `{"Hostname":"policy-node","UseTailscaleDNSSettings":"never","AllowIncomingConnections":"never","ExitNodeID":"managed-node","AllowTailscaledRestart":true,"ManagedByCaption":"<Example & Co>","AlwaysOn.Enabled":true,"AlwaysOn.OverrideWithReason":true,"ReconnectAfter":"1h","KeyExpirationNotice":"24h"}`
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		return err
	}
	n.daemonArgs = []string{"--syspolicy-file=" + path}
	if err := n.start(r.ctx, n.impl); err != nil {
		return err
	}
	for _, args := range [][]string{{"syspolicy", "list"}, {"syspolicy", "list", "--json"},
		{"syspolicy", "reload"}, {"set", "--hostname=user-node", "--accept-dns=true", "--shields-up=false"},
		{"get", "hostname"}, {"get", "accept-dns"}, {"get", "shields-up"},
		{"set", "--exit-node="}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	for _, req := range []struct{ method, path, body string }{
		{"GET", "policy/", ""}, {"GET", "policy/User", ""},
		{"POST", "set-use-exit-node-enabled?enabled=false", ""},
		{"PATCH", "prefs", `{"ExitNodeIDSet":true,"ExitNodeID":"different"}`},
	} {
		if err := recordAPI(r, n, req.method, req.path, req.body); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"down"}, {"down", "--reason=maintenance"}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, []byte(`{"Hostname":"changed-on-disk"}`), 0600); err != nil {
		return err
	}
	if err := recordCLI(r, n, "syspolicy", "reload", "--json"); err != nil {
		return err
	}
	code, body, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/shutdown", "")
	if err != nil || code != 200 || body != "" {
		return fmt.Errorf("shutdown: %d %q %v", code, body, err)
	}
	select {
	case <-n.done:
		r.record("shutdown.exited", true)
	case <-time.After(3 * time.Second):
		return fmt.Errorf("shutdown did not exit")
	}
	return nil
}
