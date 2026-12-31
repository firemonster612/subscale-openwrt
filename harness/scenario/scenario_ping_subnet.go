// tailscale ping to a peer's subnet route resolves through accepted routes only
// (PeerForIP), while whois finds no node there; a subnet router's filter admits every approved route, not just
// the first 64; and TSMP/ICMP pongs name the peer by ComputedName.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "ping-subnet", nodes: 3, pingView: pingText, run: bodyRun(withAddresses(pingSubnet))})
}

func pingSubnet(r scenarioRun) error {
	nodes := r.nodes
	var keys [3]key.NodePublic
	for i, n := range nodes {
		var err error
		keys[i], err = n.nodeKey(r.ctx)
		if err != nil {
			return err
		}
	}
	k := keys[1]
	// 100 approved routes; the last one's address lives on node1's loopback.
	route := netip.MustParsePrefix("10.123.0.0/24")
	routes := []netip.Prefix{route}
	for i := range 99 {
		routes = append(routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 124, byte(i), 0}), 24))
	}
	last := "10.124.98.1"
	if err := sys.IP(r.ctx, "-n", nodes[1].netns(), "addr", "add", last+"/32", "dev", "lo"); err != nil {
		return err
	}
	// Go's filter admits advertised routes (prefs); ours, the approved ones (self AllowedIPs).
	advertised, _ := json.Marshal(routes)
	if _, err := nodes[1].patchPrefs(r.ctx,
		fmt.Sprintf(`{"AdvertiseRoutes":%s,"AdvertiseRoutesSet":true}`, advertised)); err != nil {
		return fmt.Errorf("patch AdvertiseRoutes: %w", err)
	}
	self := r.t.control.Node(k).Clone()
	self.AllowedIPs = append(self.AllowedIPs, routes...)
	self.PrimaryRoutes = routes
	peer := self.Clone()
	if !r.t.control.AddRawMapResponse(keys[1], &tailcfg.MapResponse{Node: self}) ||
		!r.t.control.AddRawMapResponse(keys[0], &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{peer}}) {
		return fmt.Errorf("inject node1's subnet routes")
	}
	if err := waitPeers(r.ctx, nodes[0], 10*time.Second, "node1's subnet route", func(st nodeStatus) bool {
		peer := st.Peer[k.String()]
		return peer != nil && slices.Contains(peer.AllowedIPs, route.String())
	}); err != nil {
		return err
	}
	// up ran with --accept-routes=false (the default): the route has no peer.
	if _, _, err := r.observe(nodes[0], "ping", "-c", "1", "10.123.0.1"); err != nil {
		return err
	}
	if _, err := nodes[0].patchPrefs(r.ctx,
		`{"RouteAll":true,"RouteAllSet":true}`); err != nil {
		return fmt.Errorf("patch RouteAll: %w", err)
	}
	if err := pingUntilDirect(r.ctx, nodes[0], r.addresses[1]); err != nil {
		return err
	}
	if _, err := r.command(nodes[0], "ping", "-c", "1", "10.123.0.1"); err != nil {
		return err
	}
	// WhoIs matches node addresses only; an accepted route names nobody.
	if _, _, err := r.observe(nodes[0], "whois", "10.123.0.1"); err != nil {
		return err
	}
	pingCtx, stop := context.WithTimeout(r.ctx, 15*time.Second)
	err := sys.InNetns(pingCtx, nodes[0].netns(), "ping", "-c", "3", "-W", "2", last).Run()
	stop()
	r.record("node0.kernel-ping-last-route", err == nil)
	// A shared-in peer's name keeps its own DNS suffix in ComputedName.
	peer = peer.Clone()
	peer.Name = "node1.shared.example."
	if !r.t.control.AddRawMapResponse(keys[0], &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{peer}}) {
		return fmt.Errorf("inject node1's shared name")
	}
	if err := waitPeers(r.ctx, nodes[0], 10*time.Second, "node1's shared name", func(st nodeStatus) bool {
		p := st.Peer[k.String()]
		return p != nil && p.DNSName == peer.Name
	}); err != nil {
		return err
	}
	ip := peer.Addresses[0].Addr().String()
	for _, flag := range []string{"--tsmp", "--icmp"} {
		if _, _, err := r.observe(nodes[0], "ping", flag, ip); err != nil {
			return err
		}
	}
	return pingSubnetRoutecheck(r, keys, route)
}
