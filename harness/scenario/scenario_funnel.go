// Compare Funnel: the CLI's node-attribute and port gates, PeerAPI
// ingress from a peer holding the ingress cap, and the Hostinfo funnel fields.

package scenario

import (
	"context"
	_ "embed"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "funnel", nodes: 2, setup: funnelSetup, run: withACME(funnelScenario)},
		scenarioDef{name: "us-funnel", nodes: 2, userspace: []int{1}, setup: funnelSetup, run: withACME(funnelScenario)})
}

func funnelSetup(r *scenarioRun) error {
	if err := certDNSSetup(r); err != nil {
		return err
	}
	// Each new map stream would otherwise reset the caps a funnel stage sets.
	r.t.control.ModifyFirstMapResponse = nil
	r.t.control.DefaultNodeCapabilities = &tailcfg.NodeCapMap{"https": nil}
	return nil
}

const funnelPorts = "https://tailscale.com/cap/funnel-ports?ports="

// funnelScenario: node0 relays as the ingress peer (testcontrol grants every peer
// the ingress cap); node1 is node1.tail.test, serving and funneling. Nodes register
// with only "https", because testcontrol copies registration caps into the
// Capabilities list, which SetNodeCapMap cannot remove.
func funnelScenario(r scenarioRun, authority *certAuthority) error {
	ctx, cancel := context.WithTimeout(r.ctx, 150*time.Second)
	defer cancel()
	r.ctx = ctx
	a, b := r.nodes[0], r.nodes[1]
	r.t.control.EnableLifecycleRoutes()
	root := filepath.Join(a.dir, "ca.pem")
	if err := os.WriteFile(root, authority.ca.RootPEM(), 0o644); err != nil {
		return err
	}
	backend := sys.InNetns(ctx, b.netns(), "python3", "-u", "-c", funnelBackend)
	_, _, stop, err := startReady(backend)
	if err != nil {
		return err
	}
	defer stop()
	cli := func(args ...string) error { return recordCLI(r, b, args...) }
	for _, caps := range []string{"", funnelPorts + "8443,10000"} {
		capMap := tailcfg.NodeCapMap{"https": nil}
		if caps != "" {
			capMap["funnel"] = nil
			capMap[tailcfg.NodeCapability(caps)] = nil
		}
		if err := setFunnelCaps(ctx, r.t, b, capMap); err != nil {
			return err
		}
		if err := cli("funnel", "--bg", "3000"); err != nil {
			return err
		}
	}
	if err := setFunnelCaps(ctx, r.t, b, tailcfg.NodeCapMap{"https": nil, "funnel": nil, funnelPorts + "443,8443,10000": nil}); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"funnel", "--bg", "3000"},
		{"funnel", "--bg", "--tcp=10000", "3001"},
		{"serve", "--bg", "--https=8443", "3000"},
		{"funnel", "status"},
		{"funnel", "status", "--json"},
	} {
		if err := cli(args...); err != nil {
			return err
		}
	}
	if err := funnelHostinfo(ctx, r, true, false); err != nil {
		return err
	}
	peerAPI, err := peerAPIURLs(ctx, b)
	if err != nil {
		return err
	}
	for i, url := range peerAPI {
		src := []string{"203.0.113.7:4321", "[2001:db8::7]:4321"}[i%2]
		if err := funnelProbe(r, a, url, root, "on", src); err != nil {
			return err
		}
	}
	// AllowFunnel off: 443 still serves the tailnet, but ingress is refused.
	for _, args := range [][]string{{"funnel", "reset"}, {"serve", "--bg", "3000"}} {
		if err := cli(args...); err != nil {
			return err
		}
	}
	if err := funnelHostinfo(ctx, r, false, false); err != nil {
		return err
	}
	if err := funnelProbe(r, a, peerAPI[0], root, "off", "203.0.113.7:4321"); err != nil {
		return err
	}
	// An AllowFunnel entry that is false asks control to wire ingress anyway.
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	const privateConfig = `{"TCP":{"443":{"HTTPS":true}},"Web":{"node1.tail.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}},"AllowFunnel":{"node1.tail.test:443":false}}`
	if _, _, err := s.expect(ctx, "POST", privateConfig, "", 200); err != nil {
		return err
	}
	if err := funnelHostinfo(ctx, r, false, true); err != nil {
		return err
	}
	if err := funnelProbe(r, a, peerAPI[0], root, "off", "203.0.113.7:4321"); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"funnel", "reset"},
		{"set", "--shields-up"},
		{"funnel", "--bg", "3000"},
		{"set", "--shields-up=false"},
		{"funnel", "status"},
	} {
		if err := cli(args...); err != nil {
			return err
		}
	}
	return funnelHostinfo(ctx, r, false, false)
}

func setFunnelCaps(ctx context.Context, t *topology, n *node, caps tailcfg.NodeCapMap) error {
	key, err := t.registeredNodeKey(n)
	if err != nil {
		return err
	}
	t.control.SetNodeCapMap(key, caps)
	return sys.WaitFor(ctx, func() (bool, error) {
		st, err := n.statusWithoutPeers(ctx)
		if err != nil {
			return false, err
		}
		for c := range st.Self.CapMap {
			if _, ok := caps[tailcfg.NodeCapability(c)]; !ok && (c == "funnel" || strings.HasPrefix(c, funnelPorts)) {
				return false, nil
			}
		}
		for c := range caps {
			if _, ok := st.Self.CapMap[string(c)]; !ok {
				return false, nil
			}
		}
		return true, nil
	})
}

// funnelHostinfo waits until control holds the expected Hostinfo funnel fields.
func funnelHostinfo(ctx context.Context, r scenarioRun, ingress, wire bool) error {
	err := sys.WaitFor(ctx, func() (bool, error) {
		p, ok := r.t.controlNode(r.nodes[1])
		return ok && p.Hostinfo.IngressEnabled() == ingress && p.Hostinfo.WireIngress() == wire, nil
	})
	if err != nil {
		return fail("Hostinfo IngressEnabled=%v WireIngress=%v: %v", ingress, wire, err)
	}
	r.record("funnel.hostinfo", map[string]bool{"IngressEnabled": ingress, "WireIngress": wire})
	return nil
}

func funnelProbe(r scenarioRun, from *node, peerAPI, root, mode, src string) error {
	out, err := sys.InNetns(r.ctx, from.netns(), "python3", "-u", "-c", funnelIngressProbe, peerAPI, root, mode, src).CombinedOutput()
	if err != nil {
		return fail("funnel ingress %s %s: %v %s", mode, peerAPI, err, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		r.record("funnel.ingress", line)
	}
	return nil
}

//go:embed scripts/funnel_backend.py
var funnelBackend string

// funnelIngressProbe relays as dialIngressConn in tsnet_test.go does: POST, wait for
// the 101, then speak TLS (or raw TCP) to the target port through the same stream.
//
//go:embed scripts/funnel_ingress_probe.py
var funnelIngressProbe string
