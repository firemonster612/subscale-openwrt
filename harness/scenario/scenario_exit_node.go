// exit-node: node1 offers an exit node and control approves it; node0 sends its
// internet traffic through node1, without and then with LAN access, and finally
// stops; node2 stays a plain peer. node1's netns holds the only route to the
// "internet", a dummy interface at 198.51.100.1/24.

package scenario

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "exit-node", nodes: 3, matrix: matrixSubsets, cross: crossEvery, run: bodyRun(withAddresses(exitNode))})
}

const internetIP = "198.51.100.1"

// stableStatusText keeps the Funnel section and strips timing-dependent
// activity, paths and byte counts from the status table.
func stableStatusText(raw string) string {
	raw, funnel, hasFunnel := strings.Cut(raw, "\n# Funnel:")
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || strings.HasPrefix(line, "#") {
			out = append(out, line)
			continue
		}
		role := "-"
		if strings.Contains(line, "offers exit node") {
			role = "offers exit node"
		} else if strings.Contains(line, "exit node") {
			role = "exit node"
		}
		out = append(out, strings.Join(append(f[:4], role), " "))
	}
	if hasFunnel {
		out = append(out, strings.TrimRight("# Funnel:"+funnel, "\n"))
	}
	return strings.Join(out, "\n")
}

// stableExitNodeList collapses column padding in the exit-node list.
func stableExitNodeList(raw string) string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		out = append(out, strings.Join(strings.Fields(line), " "))
	}
	return strings.Join(out, "\n")
}

// observeStable records a status or exit-node command's stable output under label.
func observeStable(r scenarioRun, n *node, label string, args ...string) error {
	stdout, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	switch {
	case args[0] == "status" && len(args) > 1:
		stdout, _ = stableStatus(stdout)
	case args[0] == "status":
		stdout = stableStatusText(stdout)
	default:
		stdout = stableExitNodeList(stdout)
	}
	r.record(fmt.Sprintf("node%d.%s-%s", n.index, strings.Join(args, "-"), label),
		cliStreams{Exit: code, Stdout: stdout, Stderr: strings.TrimSpace(stderr)})
	return nil
}

func exitNode(r scenarioRun) error {
	nodes := r.nodes
	addresses := r.addresses
	a, b := nodes[0], nodes[1]
	for _, args := range [][]string{{"link", "add", "inet0", "type", "dummy"},
		{"addr", "add", internetIP + "/24", "dev", "inet0"}, {"link", "set", "inet0", "up"}} {
		if err := sys.IP(r.ctx, append([]string{"-n", b.netns()}, args...)...); err != nil {
			return err
		}
	}
	if err := sys.EnableUDPGROForwarding(b.netns(), "eth0"); err != nil {
		return err
	}
	if _, _, err := r.observe(b, b.upArgs(r.t.url, 20*time.Second, "--advertise-exit-node")...); err != nil {
		return err
	}
	if err := approveExitNode(r.ctx, r.t, a, b); err != nil {
		return err
	}
	show := func(label string) error {
		for _, args := range [][]string{{"status", "--json"}, {"status"}, {"exit-node", "list"}} {
			if err := observeStable(r, a, label, args...); err != nil {
				return err
			}
		}
		return nil
	}
	if err := show("offered"); err != nil {
		return err
	}
	if _, _, err := r.observe(a, a.upArgs(r.t.url, 20*time.Second, "--exit-node=node1")...); err != nil {
		return err
	}
	if err := waitRoutes(r, a, "exit", func(r string) bool { return strings.Contains(r, "default dev") }); err != nil {
		return err
	}
	kernelPing(r, a, internetIP, "internet")
	kernelPing(r, a, "198.51.100.2", "exit-node-lan")
	kernelPing(r, a, addresses[2], "plain-peer")
	kernelPing(r, a, "10.99.0.12", "lan")
	if err := show("selected"); err != nil {
		return err
	}
	if err := exitNodeCommands(r); err != nil {
		return err
	}
	if err := exitNodeWANFlap(r, a); err != nil {
		return err
	}
	if _, _, err := r.observe(a, a.upArgs(r.t.url, 20*time.Second, "--exit-node="+addresses[1], "--exit-node-allow-lan-access")...); err != nil {
		return err
	}
	if err := waitRoutes(r, a, "exit-lan", func(r string) bool { return strings.Contains(r, "throw 10.99.0.0/24") }); err != nil {
		return err
	}
	kernelPing(r, a, internetIP, "internet-lan")
	kernelPing(r, a, "10.99.0.12", "lan-allowed")
	if _, _, err := r.observe(a, a.upArgs(r.t.url, 20*time.Second, "--exit-node=", "--exit-node-allow-lan-access=false")...); err != nil {
		return err
	}
	if err := waitRoutes(r, a, "none", func(r string) bool { return !strings.Contains(r, "default dev") }); err != nil {
		return err
	}
	kernelPing(r, a, internetIP, "internet-none")
	control := r.t.controlObservations()
	for _, n := range nodes {
		r.record(n.hostname()+".control", control[n.hostname()])
	}
	return nil
}

// approveExitNode waits for node1 to ask for the exit routes, approves them
// as an admin would, and waits until node0 sees node1 offering them.
func approveExitNode(ctx context.Context, t *topology, a, b *node) error {
	var keys [2]key.NodePublic
	for i, n := range []*node{a, b} {
		var err error
		keys[i], err = n.nodeKey(ctx)
		if err != nil {
			return err
		}
	}
	exit := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		n := t.control.Node(keys[1])
		return n != nil && n.Hostinfo.RoutableIPs().Len() == 2, nil
	}); err != nil {
		return fail("node1 never advertised its exit routes: %v", err)
	}
	t.control.SetSubnetRoutes(keys[1], exit)
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		st, err := a.status(waitCtx)
		if err != nil {
			return false, err
		}
		return st.Peer[keys[1].String()] != nil && st.Peer[keys[1].String()].ExitNodeOption, nil
	}); err != nil {
		return fail("node0 never saw node1's exit routes: %v", err)
	}
	return nil
}
