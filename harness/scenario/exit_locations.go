// Compare exit-node location tables, priorities, and country filters.

package scenario

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func exitNodeLocationLists(r scenarioRun, a *node) error {
	nodeKey, err := a.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	var peers []*tailcfg.Node
	for i, location := range []tailcfg.Location{
		{Country: "Sweden", CountryCode: "SE", City: "Stockholm", CityCode: "STO", Priority: 1},
		{Country: "Sweden", CountryCode: "SE", City: "Stockholm", CityCode: "STO", Priority: 10},
		{Country: "Sweden", CountryCode: "SE", City: "Gothenburg", CityCode: "GOT", Priority: 10},
		{Country: "Canada", CountryCode: "CA", City: "Montréal", CityCode: "YUL", Priority: 3},
	} {
		prefix := netip.MustParsePrefix(fmt.Sprintf("100.64.90.%d/32", i+1))
		peers = append(peers, &tailcfg.Node{ID: tailcfg.NodeID(9000 + i), StableID: tailcfg.StableNodeID(fmt.Sprintf("location%d", i)),
			Name: fmt.Sprintf("location%d.mullvad.ts.net.", i), Key: key.NewNode().Public(), Online: new(true),
			IsWireGuardOnly: true, Addresses: []netip.Prefix{prefix},
			AllowedIPs: []netip.Prefix{prefix, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			Hostinfo:   (&tailcfg.Hostinfo{Location: &location}).View()})
	}
	peers[1].Name = "zlocation1.mullvad.ts.net."
	if !r.t.control.AddRawMapResponse(nodeKey, &tailcfg.MapResponse{PeersChanged: peers}) {
		return fail("send exit locations")
	}
	waitCtx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		body, err := a.localAPI(waitCtx, localAPIStatusPath)
		return strings.Contains(body, "location3.mullvad"), err
	}); err != nil {
		return err
	}
	for _, filter := range []string{"", "Sweden", "sweden", "SE", "Canada"} {
		out, stderr, code, err := a.cli(r.ctx, "exit-node", "list", "--filter="+filter)
		if err != nil {
			return err
		}
		r.record("exit.location-list-"+filter, exitCLIResult{Output: out, Stderr: stderr, Code: code})
	}
	st, err := a.status(r.ctx)
	if err != nil {
		return err
	}
	for _, p := range st.Peer {
		if p.ExitNode {
			r.record("exit.selected-active", p.Active)
		}
	}
	return nil
}
