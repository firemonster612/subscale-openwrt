// Compare full CLI status with a selected exit node that also advertises a subnet.

package scenario

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "status-json-routes", nodes: 2, run: bodyRun(statusJSONRoutes)})
}

func statusJSONRoutes(r scenarioRun) error {
	client, router := r.nodes[0], r.nodes[1]
	subnet := netip.MustParsePrefix("198.51.100.0/24")
	if err := sys.EnableUDPGROForwarding(router.netns(), "eth0"); err != nil {
		return err
	}
	if _, err := r.command(router, "set", "--advertise-exit-node", "--advertise-routes="+subnet.String()); err != nil {
		return err
	}
	routerKey, err := router.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		n := r.t.control.Node(routerKey)
		return n != nil && n.Hostinfo.RoutableIPs().Len() == 3, nil
	}); err != nil {
		return fail("node1 did not advertise an exit node and subnet: %v", err)
	}
	r.t.control.SetSubnetRoutes(routerKey, []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"), subnet,
	})
	if err := waitPeers(ctx, client, 5*time.Second, "approved exit and subnet routes", func(st nodeStatus) bool {
		p := st.Peer[routerKey.String()]
		return p != nil && p.ExitNodeOption && slices.Contains(p.AllowedIPs, subnet.String())
	}); err != nil {
		return err
	}
	if _, err := r.command(client, "set", "--exit-node="+router.hostname(), "--accept-routes"); err != nil {
		return err
	}
	if err := waitPeers(ctx, client, 5*time.Second, "selected exit node", func(st nodeStatus) bool {
		p := st.Peer[routerKey.String()]
		return p != nil && p.ExitNode && st.ExitNodeStatus != nil && len(p.PeerAPIURL) == 2
	}); err != nil {
		return err
	}
	for _, n := range r.nodes {
		for _, flags := range [][]string{{"--json"}, {"--json", "--peers=false"}} {
			if err := recordFullCLI(r, n, true, append([]string{"status"}, flags...)...); err != nil {
				return err
			}
		}
	}
	return nil
}
