// Compare the candidate list and relay-specific Prometheus metrics.

package scenario

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "peer-relay-diagnostics", nodes: 2, setup: relayDiagnosticsSetup,
		run: bodyRun(withAddresses(peerRelayDiagnostics))})
}

const relayDiagnosticPeers = 17

func relayDiagnosticsSetup(r *scenarioRun) error {
	if err := peerRelaySetup(r); err != nil {
		return err
	}
	r.addPeers(relayDiagnosticPeers)
	for _, peer := range r.t.control.AllNodes() {
		peer.Cap = tailcfg.CurrentCapabilityVersion
		r.t.control.UpdateNode(peer)
	}
	return nil
}

func peerRelayDiagnostics(r scenarioRun) error {
	n := r.nodes[1]
	stdout, stderr, code, err := n.cli(r.ctx, "debug", "peer-relay-servers")
	if err != nil {
		return err
	}
	r.record("relay.candidates.cli", cliStreams{Exit: code, Stdout: stdout, Stderr: stderr})
	client := n.localAPIClient()
	defer client.transport.CloseIdleConnections()
	res, err := client.stream(r.ctx, "POST", "/localapi/v0/debug?action=peer-relay-servers", nil, nil, 0)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return err
	}
	var candidates []string
	if err := json.Unmarshal(body, &candidates); err != nil ||
		len(candidates) != relayDiagnosticPeers+len(r.nodes) ||
		!strings.Contains(string(body), r.addresses[1]) {
		return fail("relay candidates: expected %d candidates including self, got %s: %v",
			relayDiagnosticPeers+len(r.nodes), body, err)
	}
	r.record("relay.candidates.api", map[string]any{"status": res.StatusCode, "body": string(body), "type": res.Header.Get("Content-Type")})
	for _, step := range []struct{ name, port string }{{"initial", ""}, {"on", relayPort}, {"off", ""}, {"restart", relayPort}} {
		if step.name != "initial" {
			if _, _, code, err := n.cli(r.ctx, "set", "--relay-server-port="+step.port); err != nil || code != 0 {
				return fmt.Errorf("set relay port %q: exit %d, %v", step.port, code, err)
			}
		}
		if err := recordRelayMetrics(r, n, step.name, false); err != nil {
			return err
		}
	}
	return nil
}

func recordRelayMetrics(r scenarioRun, n *node, phase string, forwarded bool) error {
	for _, endpoint := range []string{"metrics", "usermetrics"} {
		status, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/"+endpoint, "")
		if err != nil || status != 200 {
			return fmt.Errorf("relay %s: HTTP %d, %v", endpoint, status, err)
		}
		rows := []string{}
		for _, line := range strings.Split(body, "\n") {
			if !strings.Contains(line, "udprelay_") && !strings.Contains(line, "tailscaled_peer_relay_") {
				continue
			}
			if !strings.HasPrefix(line, "#") && forwarded {
				name, value, _ := strings.Cut(line, " ")
				if value != "0" {
					line = name + " positive"
				}
			}
			rows = append(rows, line)
		}
		sort.Strings(rows)
		r.record("relay."+phase+"."+endpoint, rows)
	}
	return nil
}
