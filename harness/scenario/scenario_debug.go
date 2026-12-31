// Compare debug commands and action responses through real LocalAPI sockets.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"subscale/harness/sys"
	"time"
)

func init() {
	register(scenarioDef{name: "debug-core", nodes: 1, setup: sshPolicySetup, prepareNode: prepareDebugNode, run: bodyRun(debugCore)},
		scenarioDef{name: "debug-portmap", nodes: 1, run: bodyRun(debugPortmap)},
		scenarioDef{name: "debug-userspace", nodes: 2, userspace: []int{1}, run: bodyRun(debugUserspace)})
}

func debugCore(r scenarioRun) error {
	n := r.nodes[0]
	omitted, err := n.omits("debug")
	if err != nil {
		return err
	}
	if omitted {
		return debugOmitted(r, n)
	}
	if err := debugProbeFixture(r.ctx, r.t, n); err != nil {
		return err
	}
	if err := recordDebugCLI(r, n); err != nil {
		return err
	}
	if err := debugDERPFailures(r, n); err != nil {
		return err
	}
	for _, method := range []string{"GET", "POST", "HEAD"} {
		for _, path := range []string{"debug", "debug?action=missing", "debug?action=peer-disco-keys",
			"debug-packet-filter-rules", "debug-packet-filter-matches", "debug-rotate-disco-key",
			"debug-optional-features", "debug-peer-endpoint-changes", "debug-peer-endpoint-changes?ip=100.64.99.99",
			"watch-ipn-bus?mask=8", "watch-ipn-bus?mask=256", "watch-ipn-bus?mask=65536", "watch-ipn-bus?mask=524288"} {
			code, body, err := n.localAPIRequest(r.ctx, method, "/localapi/v0/"+path, "")
			if err != nil {
				return err
			}
			var value any
			if json.Unmarshal([]byte(body), &value) == nil {
				body = jsonText(value)
			}
			r.record("debug.api", localAPIStatus{Method: method, Path: path, Status: code, Body: body})
		}
	}
	code, body, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/debug?action=rotate-disco-key", "")
	if err != nil || code != 200 {
		return fmt.Errorf("rotate disco key: %d %s: %v", code, body, err)
	}
	if err := debugFile(r, n); err != nil {
		return err
	}
	if err := debugComponentLogging(r, n); err != nil {
		return err
	}
	if err := debugDERPAction(r, n); err != nil {
		return err
	}
	if err := debugNotify(r, n); err != nil {
		return err
	}
	if err := debugWatchEngine(r, n); err != nil {
		return err
	}
	if err := debugWatchPolicy(r, n); err != nil {
		return err
	}
	if err := debugLarge(r, n); err != nil {
		return err
	}
	if err := debugHistory(r, n); err != nil {
		return err
	}
	if err := debugClientVersion(r, n); err != nil {
		return err
	}
	if err := debugPeerNotify(r, n); err != nil {
		return err
	}
	if err := debugWatchFlags(r, n); err != nil {
		return err
	}
	if err := debugPretty(r, n); err != nil {
		return err
	}
	// v1.104.7 breakTCPConnsLinux closes descriptors behind Go's net.Conn owners.
	// Run it last so stale connections cannot write into a later reused LocalAPI fd.
	for _, action := range []string{"rotate-disco-key", "break-tcp-conns"} {
		out, stderr, code, err := n.cli(r.ctx, "debug", action)
		if err != nil || code != 0 {
			return fmt.Errorf("debug %s: %d %s: %v", action, code, stderr, err)
		}
		r.record("debug.final-action", map[string]any{"action": action, "stdout": out, "stderr": stderr, "exit": code})
	}
	return nil
}

func debugDERPAction(r scenarioRun, n *node) error {
	const path = "/localapi/v0/debug?action=force-prefer-derp"
	for _, input := range []string{"", "null", "1", "0", "1.5", `"1"`, "[]", "{}", "false", "9223372036854775808"} {
		code, body, err := n.localAPIRequest(r.ctx, "POST", path, input)
		if err != nil {
			return err
		}
		r.record("debug.prefer-derp", map[string]any{"input": input, "body": body, "status": code})
	}
	return nil
}

func debugComponentLogging(r scenarioRun, n *node) error {
	for _, args := range [][]string{
		{"debug", "component-logs", "magicsock"},
		{"debug", "component-logs", "--for=1m2.5s", "magicsock"},
		{"debug", "component-logs", "--for=0s", "magicsock"},
		{"debug", "component-logs", "--for=0s", "sockstats"},
		{"debug", "component-logs", "--for=0s", "syspolicy"},
	} {
		out, stderr, code, err := n.cli(r.ctx, args...)
		if err != nil {
			return err
		}
		r.record("debug.component", cliResult{Args: args, Stdout: out, Stderr: stderr, Exit: code})
	}
	path := "/localapi/v0/component-debug-logging?component=magicsock&secs=invalid"
	code, body, err := n.localAPIRequest(r.ctx, "POST", path, "")
	if err != nil {
		return err
	}
	r.record("debug.component-api", localAPIStatus{Path: path, Status: code, Body: body})
	return debugComponentTimer(r, n)
}

func debugComponentTimer(r scenarioRun, n *node) error {
	logPath := filepath.Join(filepath.Dir(n.dir), "node0.log")
	before, err := os.Stat(logPath)
	if err != nil {
		return err
	}
	args := []string{"debug", "component-logs", "--for=1s", "magicsock"}
	_, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil || code != 0 {
		return fmt.Errorf("debug %v: %d %s: %v", args, code, stderr, err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	const line = `debugging logging for component "magicsock" disabled (by timer)`
	if err := sys.WaitForDelay(ctx, func() (bool, error) {
		logs, err := os.ReadFile(logPath)
		if err != nil {
			return false, err
		}
		return strings.Contains(string(logs[before.Size():]), line), nil
	}, 20*time.Millisecond); err != nil {
		return fmt.Errorf("missing component log %q: %w", line, err)
	}
	r.record("debug.component-log", line)
	return nil
}

func recordDebugCLI(r scenarioRun, n *node) error {
	for _, args := range [][]string{
		{}, {"restun"}, {"rebind"}, {"derp-set-on-demand"}, {"derp-unset-on-demand"},
		{"break-derp-conns"}, {"pick-new-derp"}, {"force-prefer-derp", "0"},
		{"force-netmap-update"}, {"control-knobs"}, {"derp-map"}, {"prefs"}, {"netmap"},
		{"derp", "missing-region"}, {"watch-ipn", "--initial", "--count=1"},
		{"watch-ipn", "--initial", "--count=-1"},
		{"prefs", "--pretty"}, {"derp", "1"},
		{"--file=get"}, {"localapi", "-v", "GET", "debug?action=restun"},
		{"localapi", "HEAD", "debug"}, {"localapi", "-v", "HEAD", "prefs"},
		{"watch-ipn", "--initial", "--initial-health", "--initial-client-version", "--count=1"},
		{"watch-ipn", "--initial-status", "--count=1"},
		{"watch-ipn", "--initial-drive-shares", "--count=1"},
		{"watch-ipn", "--initial", "--initial-outgoing-files", "--count=1"},
		{"watch-ipn", "--peer-wireguard-state", "--count=1"},
		{"dial-types", "--network=udp", "127.0.0.1", "9"},
		{"dial-types", "--network=tcp", bridgeIP, "80"},
		{"dial-types", "--network=tcp", "127.0.0.1", "9"},
		{"dial-types", "--network=udp", "::1", "9"},
		{"dial-types", "127.0.0.1", "bad"}, {"portmap", "--duration=1s"},
		{"reload-config"}, {"set-expire"}, {"set-expire", "--in=1h"},
		{"metrics"}, {"statedir"}, {"local-creds"}, {"env"}, {"clear-netmap-cache"}, {"via", "42", "192.0.2.0/24"},
		{"via", "fd7a:115c:a1e0:b1a:0:2a:c000:200/120"},
		{"resolve", "127.0.0.1"}, {"stat", "/missing-subscale-debug"}, {"stat", "/etc/hostname", "/dev/null", "/dev"},
		{"component-logs", "--for=0s", "missing"}, {"dev-store-set", "key", "value"},
		{"test-risk"}, {"test-risk", "--accept-risk=lose-ssh"}, {"test-risk", "--accept-risk=all"},
		{"test-risk", "--accept-risk=lose-ssh,test-risk"}, {"test-risk", "extra"},
		{"dev-store-set", "--danger", "debug-core", "value"},
		{"dev-store-set", "--danger", "debug-core-large", strings.Repeat("x+ &λ", 128)},
		{"localapi", "POST", "debug?action=notify", `{"ErrMessage":"debug-core"}`},
		{"localapi", "GET", "debug?action=restun"}, {"restun", "extra"},
	} {
		if len(args) > 0 && args[0] == "pick-new-derp" {
			if err := debugWaitHome(r.ctx, n, "test"); err != nil {
				return err
			}
		}
		out, stderr, exit, err := n.cli(r.ctx, append([]string{"debug"}, args...)...)
		if err != nil {
			return err
		}
		var value any
		if json.Unmarshal([]byte(out), &value) == nil {
			if len(args) > 0 && args[0] == "watch-ipn" {
				if m, ok := value.(map[string]any); ok {
					if _, present := m["SessionID"]; present {
						m["SessionID"] = "<session>"
					}
				}
			}
			if len(args) > 0 && args[0] == "netmap" {
				debugNetmapObservation(value)
			}
			out = jsonText(value)
		}
		if len(args) > 0 && args[0] == "localapi" {
			lines := strings.Split(out, "\r\n")
			for i, line := range lines {
				if strings.HasPrefix(line, "Date: ") {
					lines[i] = "Date: <date>"
				}
			}
			out = strings.Join(lines, "\r\n")
		}
		if len(args) > 0 && args[0] == "metrics" {
			out = jsonText(internalMetricStructure(out))
		}
		if len(args) > 0 && args[0] == "env" {
			lines := strings.Split(out, "\n")
			for i, line := range lines {
				if strings.HasPrefix(line, "TMPDIR=") {
					lines[i] = "TMPDIR=<worker-tmp>"
				}
			}
			out = strings.Join(lines, "\n")
		}
		out = infoPorts.ReplaceAllString(out, "${1}12345")
		if len(args) > 0 && args[0] == "dial-types" {
			lines := strings.Split(strings.TrimSpace(out), "\n")
			sort.Strings(lines)
			out = strings.Join(lines, "\n") + "\n"
		}
		r.record("debug.cli", map[string]any{"args": args, "out": out, "stderr": strings.TrimSpace(stderr), "exit": exit})
	}
	return nil
}

func debugOmitted(r scenarioRun, n *node) error {
	reply, err := rawExchange(n, "POST /localapi/v0/bugreport?record=true HTTP/1.1\r\n"+
		"Host: local-tailscaled.sock\r\nContent-Length: 0\r\n\r\n")
	if err != nil {
		return err
	}
	r.record("omitted.bugreport-record", rawDate.ReplaceAllString(reply, "Date: DATE"))
	for _, path := range []string{"debug?action=restun", "debug-packet-filter-rules", "debug-rotate-disco-key"} {
		status, body, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/"+path, "")
		if err != nil {
			return err
		}
		r.record("omitted.debug-api", localAPIStatus{Path: path, Status: status, Body: body})
	}
	for _, args := range [][]string{{}, {"via", "42", "192.0.2.0/24"}, {"local-creds"},
		{"prefs"}, {"prefs", "--pretty"}, {"derp-map"}, {"netmap"}, {"restun"},
		{"derp", "missing-region"}, {"portmap", "--duration=1s"},
		{"watch-ipn", "--initial", "--count=1"}, {"--file=get"}} {
		out, stderr, code, err := n.cli(r.ctx, append([]string{"debug"}, args...)...)
		if err != nil {
			return err
		}
		if len(args) > 0 && args[0] == "watch-ipn" {
			var value map[string]any
			if json.Unmarshal([]byte(out), &value) == nil {
				if _, ok := value["SessionID"]; ok {
					value["SessionID"] = "<session>"
				}
				out = jsonText(value)
			}
		}
		out = infoPorts.ReplaceAllString(out, "${1}12345")
		r.record("omitted.debug-cli", cliResult{Args: args, Stdout: out, Stderr: stderr, Exit: code})
	}
	return nil
}

// Hostinfo construction belongs to the daemon's existing registration path;
// this batch checks that debug preserves its host identity and live map fields.
func debugNetmapObservation(value any) {
	m, ok := value.(map[string]any)
	if !ok {
		return
	}
	if self, ok := m["SelfNode"].(map[string]any); ok {
		if host, ok := self["Hostinfo"].(map[string]any); ok {
			self["Hostinfo"] = map[string]any{"Hostname": host["Hostname"], "OS": host["OS"]}
		}
		delete(self, "Capabilities")
	}
}
