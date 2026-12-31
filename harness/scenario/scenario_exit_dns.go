// Prove exit DNS uses the advertised PeerAPI, with endpoint and access rejections.

package scenario

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "exit-node-dns", nodes: 3, setup: exitNodeDNSSetup, acceptDNS: true,
		prepareNode: prepareExitDNSNode, matrix: matrixSubsets, run: bodyRun(withAddresses(exitNodeDNS))})
}

func exitNodeDNSSetup(r *scenarioRun) error {
	r.t.control.AllNodesSameUser = false
	if err := r.t.magicDNSConfig(); err != nil {
		return err
	}
	r.t.control.DNSConfig.ExitNodeFilteredSet = []string{".blocked.test"}
	return nil
}

// Each daemon gets a private resolv.conf, so its PeerAPI resolver sees Quad100
// and uses the controlled defaults instead of the container's external DNS.
func prepareExitDNSNode(r *scenarioRun, n *node) error {
	if err := prepareDNSOS(n, dnsOSPlain); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(n.dir, "dns-etc/resolv.conf"), []byte("nameserver 100.100.100.100\n"), 0644)
}

// Observe a distinct source resolver before switching to the exit resolver.
func selectExitDNS(ctx context.Context, t *topology, a *node, address string) error {
	_, sourceKey, err := peerAPIPorts(ctx, t, a)
	if err != nil {
		return err
	}
	sourceDNS := *t.control.DNSConfig
	sourceDNS.Resolvers = sourceDNS.Routes["split.test"]
	if !t.control.AddRawMapResponse(sourceKey, &tailcfg.MapResponse{DNSConfig: &sourceDNS}) {
		return fmt.Errorf("inject distinct source DNS")
	}
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		lines, err := magicDNSQuery(wait, a, "100.100.100.100", "+notcp", [2]string{"external.test", "A"})
		return strings.Contains(strings.Join(lines, " "), "192.0.2.81"), err
	}); err != nil {
		return fmt.Errorf("source DNS did not switch: %w", err)
	}
	if _, err := a.patchPrefs(ctx, fmt.Sprintf(`{"ExitNodeIP":%q,"ExitNodeIPSet":true}`, address)); err != nil {
		return fmt.Errorf("select exit: %w", err)
	}
	return nil
}

func exitNodeDNS(r scenarioRun) error {
	nodes := r.nodes
	addresses := r.addresses
	a, b := nodes[0], nodes[1]
	if _, err := b.patchPrefs(r.ctx, `{"AdvertiseRoutes":["0.0.0.0/0","::/0"],"AdvertiseRoutesSet":true}`); err != nil {
		return fmt.Errorf("advertise exit: %w", err)
	}
	if err := approveExitNode(r.ctx, r.t, a, b); err != nil {
		return err
	}
	ports, exitKey, err := peerAPIPorts(r.ctx, r.t, b)
	if err != nil {
		return err
	}
	r.record("peerapi.services", map[string]bool{"peerapi4": ports["peerapi4"] != 0, "peerapi6": ports["peerapi6"] != 0,
		"peerapi-dns-proxy": ports["peerapi-dns-proxy"] == 1})
	// Only node0 has autogroup:internet. Node2 is a known peer of another user.
	sourceKey, err := a.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	source := r.t.control.Node(sourceKey).Clone()
	source.CapMap["exit-dns-test"] = []tailcfg.RawMessage{}
	r.t.control.SetNodeCapMap(sourceKey, source.CapMap)
	rules := []tailcfg.FilterRule{{SrcIPs: []string{"cap:exit-dns-test"}, DstPorts: []tailcfg.NetPortRange{
		{IP: "0.0.0.0/0", Ports: tailcfg.PortRange{First: 0, Last: 65535}},
		{IP: "::/0", Ports: tailcfg.PortRange{First: 0, Last: 65535}},
	}}}
	if !r.t.control.AddRawMapResponse(exitKey, &tailcfg.MapResponse{PacketFilter: rules, PeersChanged: []*tailcfg.Node{source}}) {
		return fmt.Errorf("inject exit DNS ACL")
	}
	if err := selectExitDNS(r.ctx, r.t, a, addresses[1]); err != nil {
		return err
	}
	// Wait for both the service advertisement and exit route to reach node0.
	wait, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	var lines []string
	err = sys.WaitFor(wait, func() (bool, error) {
		var err error
		lines, err = magicDNSQuery(wait, a, "100.100.100.100", "+notcp", [2]string{"external.test", "A"})
		return strings.Contains(strings.Join(lines, " "), "192.0.2.80"), err
	})
	if err != nil {
		return fmt.Errorf("exit DNS: %v: %v", err, lines)
	}
	for _, transport := range []string{"+notcp", "+tcp"} {
		lines, err := magicDNSQuery(r.ctx, a, "100.100.100.100", transport, [2]string{"external.test", "A"})
		if err != nil {
			return err
		}
		r.record("exit-dns."+transport, lines)
	}
	return exitDNSAccess(r, addresses[1], ports["peerapi4"])
}

func exitDNSAccess(r scenarioRun, address string, port uint16) error {
	a := r.nodes[0]
	for _, n := range []*node{a, r.nodes[2]} {
		out, err := runDNSProbe(r.ctx, n, "-c", peerAPIDNSProbe, address, fmt.Sprint(port), fmt.Sprint(n.index))
		if err != nil {
			return fmt.Errorf("node%d PeerAPI probe: %v: %s", n.index, err, out)
		}
		r.record(fmt.Sprintf("node%d.peerapi", n.index), strings.Split(strings.TrimSpace(string(out)), "\n"))
	}
	// Force a physical-network source to the listener. Linux's SO_BINDTODEVICE
	// must reject its handshake before HTTP/source lookup can be reached.
	stranger := r.nodes[2]
	for _, args := range [][]string{{"route", "add", address + "/32", "via", "10.99.0.11", "dev", "eth0"},
		{"rule", "add", "pref", "10", "to", address, "lookup", "main"}} {
		if err := sys.IP(r.ctx, append([]string{"-n", stranger.netns()}, args...)...); err != nil {
			return err
		}
	}
	out, err := sys.InNetns(r.ctx, stranger.netns(), "python3", "-c", exitDNSNonPeer, address, fmt.Sprint(port)).CombinedOutput()
	if err != nil {
		return err
	}
	r.record("non-peer", strings.TrimSpace(string(out)))
	if strings.TrimSpace(string(out)) != "rejected" {
		return fmt.Errorf("physical source reached PeerAPI")
	}
	return nil
}

//go:embed scripts/peer_api_dns_probe.py
var peerAPIDNSProbe string

//go:embed scripts/exit_dns_non_peer.py
var exitDNSNonPeer string
