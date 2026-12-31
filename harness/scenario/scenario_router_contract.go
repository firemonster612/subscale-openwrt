// Drive a kernel-backed router with the firmware's CLI and cleanup commands.

package scenario

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"time"

	"subscale/harness/sys"
)

const (
	routerContractName = "router-contract"
	routerPeerSubnet   = "10.123.0.0/24"
	routerSetHostname  = "firmware-router"
)

var routerAuthURL = regexp.MustCompile(`(https://controlplane\.tailscale\.com/auth/)[0-9a-f]+\b`)

// The router contract's status adds these fields to the stable subset.
type routerStatusFields struct {
	TUN            *bool
	AuthURL        string
	CurrentTailnet *struct{ Name string }
	Health         []string
}

type routerPeerStatus struct {
	peerStatus
	PrimaryRoutes []string `json:",omitempty"`
}

func init() {
	register(scenarioDef{name: routerContractName, nodes: 3, node0: startRouterNode, run: idleRun(routerContract),
		statusView: routerStableStatus, line: routerLine, matrix: matrixSubsets, cross: crossNode0, privateUTS: true})
}

// routerStableStatus is the stable status subset plus peers' primary routes and
// the router contract's fields.
func routerStableStatus(raw string) (string, error) {
	var s struct {
		BackendState   string
		Self           *peerStatus
		ExitNodeStatus *exitNodeStatus
		Peer           map[string]*routerPeerStatus
		routerStatusFields
	}
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return "", err
	}
	peers, err := sortedPeers(s.Peer, func(p routerPeerStatus) string { return p.HostName })
	if err != nil {
		return "", err
	}
	for _, p := range peers {
		sort.Strings(p.PrimaryRoutes)
	}
	sort.Strings(s.Health)
	return jsonText(struct {
		BackendState   string
		Self           *peerStatus
		ExitNodeStatus *exitNodeStatus `json:",omitempty"`
		Peers          []routerPeerStatus
		routerStatusFields
	}{s.BackendState, s.Self, s.ExitNodeStatus, peers, s.routerStatusFields}), nil
}

// routerLine hides the login token in the firmware control URL.
func routerLine(_, raw string, normalize func(string) string) (string, bool) {
	return routerAuthURL.ReplaceAllString(normalize(raw), "$1<token>"), true
}

func routerContract(r scenarioRun) error {
	n := r.nodes[0]
	for _, tag := range []string{"usermetrics"} {
		omitted, err := n.omits(tag)
		if err != nil {
			return err
		}
		if omitted {
			return fail("router daemon omits %s", tag)
		}
	}
	if err := routerPeers(r); err != nil {
		return err
	}
	if err := routerLogConfig(r, n); err != nil {
		return err
	}
	if err := routerUp(r, "1"); err != nil {
		return err
	}
	if err := routerRow(r, "1"); err != nil {
		return err
	}
	// Record the monitor's separate status command as well as the row 1 snapshot.
	if err := routerRow(r, "2"); err != nil {
		return err
	}
	if err := routerRow(r, "3", "up", "--auth-key", routerAuthKey); err != nil {
		return err
	}
	if err := routerKernelState(r, n, "row3"); err != nil {
		return err
	}
	if _, _, err := routerCLI(r, "4", "set", "--hostname", routerSetHostname); err != nil {
		return err
	}
	// Both daemons report the hostname from the self node, which changes only
	// when control echoes the new Hostinfo: set returns before that.
	if err := routerWaitForHostname(r, routerSetHostname); err != nil {
		return err
	}
	if err := routerRow(r, "4"); err != nil {
		return err
	}
	if err := routerSetRows(r); err != nil {
		return err
	}
	if err := routerRow(r, "9.down", "down"); err != nil {
		return err
	}
	if err := routerUp(r, "9.up"); err != nil {
		return err
	}
	// Both daemons can reach Running on the retained map before receiving
	// the first streamed map from the new control client.
	if err := routerWaitForHostname(r, routerOSHostname); err != nil {
		return err
	}
	if err := routerRow(r, "9.up"); err != nil {
		return err
	}
	if err := routerRow(r, "9.logout", "logout"); err != nil {
		return err
	}
	if err := routerKernelState(r, n, "row9"); err != nil {
		return err
	}
	n.stop()
	if err := routerCleanup(r, n, n.impl, "stop"); err != nil {
		return err
	}
	return routerKernelState(r, n, "after-cleanup")
}

func routerPeers(r scenarioRun) error {
	exit := r.nodes[1]
	for _, args := range [][]string{{"link", "add", "inet0", "type", "dummy"},
		{"addr", "add", internetIP + "/24", "dev", "inet0"}, {"addr", "add", "10.123.0.1/24", "dev", "inet0"},
		{"link", "set", "inet0", "up"}} {
		if err := sys.IP(r.ctx, append([]string{"-n", exit.netns()}, args...)...); err != nil {
			return err
		}
	}
	if err := sys.Sysctl(r.ctx, exit.netns(), "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"); err != nil {
		return err
	}
	if err := sys.EnableUDPGROForwarding(exit.netns(), "eth0"); err != nil {
		return err
	}
	for _, n := range r.nodes[1:] {
		args := n.upArgs(r.t.url, 20*time.Second, "--auth-key", routerAuthKey)
		if n == exit {
			args = append(args, "--advertise-exit-node", "--advertise-routes="+routerPeerSubnet)
		}
		_, stderr, code, err := n.cli(r.ctx, args...)
		if err != nil || code != 0 {
			return fail("node%d fixture up: exit %d, %v, stderr %q", n.index, code, err, stderr)
		}
	}
	publicKey, err := exit.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"), netip.MustParsePrefix(routerPeerSubnet)}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		node := r.t.control.Node(publicKey)
		if node == nil {
			return false, nil
		}
		advertised := node.Hostinfo.RoutableIPs().AsSlice()
		return !slices.ContainsFunc(routes, func(route netip.Prefix) bool {
			return !slices.Contains(advertised, route)
		}), nil
	}); err != nil {
		return fail("node1 did not advertise exit and subnet routes: %v", err)
	}
	r.t.control.SetSubnetRoutes(publicKey, routes)
	return nil
}

func routerCLI(r scenarioRun, row string, args ...string) (string, int, error) {
	return observeCommand(r, r.nodes[0], "row"+row+".cli", args)
}

func routerRow(r scenarioRun, row string, args ...string) error {
	if len(args) != 0 {
		if _, _, err := routerCLI(r, row, args...); err != nil {
			return err
		}
	}
	_, _, err := routerCLI(r, row, "status", "--json")
	return err
}

// routerUp runs the firmware's up and records whether it returned within 3 s.
func routerUp(r scenarioRun, row string) error {
	started := time.Now()
	if _, _, err := routerCLI(r, row, "up", "--reset", "--timeout", "1s"); err != nil {
		return err
	}
	r.record("row"+row+".returned-within-3s", time.Since(started) < 3*time.Second)
	return nil
}

func routerWaitForHostname(r scenarioRun, hostname string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		st, err := r.nodes[0].statusWithoutPeers(ctx)
		if err != nil {
			return false, err
		}
		return st.BackendState == "Running" && st.Self != nil &&
			st.Self.Online && st.Self.HostName == hostname, nil
	})
	if err != nil {
		return fail("router did not reach Running as %s on a live map stream: %v", hostname, err)
	}
	return nil
}

func routerSetRows(r scenarioRun) error {
	n := r.nodes[0]
	for _, step := range []struct {
		label string
		flags []string
		// firmwareEdits makes the firmware's own route edits after the row.
		firmwareEdits bool
		// table54 records table 54's routes after the row.
		table54 bool
	}{
		{label: "5.on", flags: []string{"--accept-routes"}},
		{label: "5.off", flags: []string{"--accept-routes=false"}},
		{label: "6.on", flags: []string{"--advertise-routes=10.9.0.0/24,10.9.1.0/24"}},
		{label: "6.off", flags: []string{"--advertise-routes="}},
		{label: "7.on", flags: []string{"--advertise-exit-node"}},
		{label: "7.off", flags: []string{"--advertise-exit-node=false"}},
		{label: "8.select", flags: []string{"--exit-node", "node1"}},
		{label: "8.lan-on", flags: []string{"--exit-node-allow-lan-access"}, firmwareEdits: true},
		{label: "8.clear", flags: []string{"--exit-node="}, table54: true},
		{label: "8.lan-off", flags: []string{"--exit-node-allow-lan-access=false"}, table54: true},
	} {
		if err := routerRow(r, step.label, append([]string{"set"}, step.flags...)...); err != nil {
			return err
		}
		if err := routerKernelState(r, n, "row"+step.label); err != nil {
			return err
		}
		if step.firmwareEdits {
			if err := routerFirmwareEdits(r); err != nil {
				return err
			}
		}
		if step.table54 {
			routes, err := sortedTableRoutes(r.ctx, n, "-4", "54")
			if err != nil {
				return err
			}
			r.record("row"+step.label+".table54", routes)
		}
	}
	return nil
}

func routerLogConfig(r scenarioRun, n *node) error {
	for _, path := range []struct{ label, dir string }{{"state-dir", n.dir}, {"default-dir", routerLogsDir}} {
		_, err := os.Stat(filepath.Join(path.dir, "tailscaled.log.conf"))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		r.record("node0.log-config."+path.label, err == nil)
	}
	return nil
}

func routerFirmwareEdits(r scenarioRun) error {
	n := r.nodes[0]
	if err := routerDeleteDrop(r, n); err != nil {
		return err
	}
	if err := routerAddTable54(r, n); err != nil {
		return err
	}
	if err := routerKernelState(r, n, "row8.firmware-edits"); err != nil {
		return err
	}
	st, err := n.status(r.ctx)
	if err != nil {
		return err
	}
	var addr string
	if st.Self != nil {
		for _, ip := range st.Self.TailscaleIPs {
			if parsed, err := netip.ParseAddr(ip); err == nil && parsed.Is4() {
				addr = ip
				break
			}
		}
	}
	if addr == "" {
		r.record("node2.kernel-ping-router", false)
	} else {
		kernelPing(r, r.nodes[2], addr, "router")
	}
	return routerExitPing(r)
}

func routerExitPing(r scenarioRun) error {
	var result error
	// check-omit-router uses the reference with its original omit closure.
	refOmitsC2N, err := sys.DaemonOmits(refImpl.String(), "c2n")
	if err != nil {
		return err
	}
	if refOmitsC2N {
		exitDaemon := r.nodes[1].impl.daemon
		want := exitDaemon == oursImpl
		record := r.record
		r.record = func(label string, success any) {
			if success != want {
				result = fail("router profile exit via %s: ping succeeded=%t, want %t", exitDaemon, success, want)
				return
			}
			record(label, "exit-node ping: works in ours; the reference's ts_omit_c2n closure excludes the exit destination from its inbound filter")
		}
	}
	kernelPing(r, r.nodes[0], internetIP, "router-exit")
	return result
}
