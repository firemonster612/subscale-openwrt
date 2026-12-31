// A peer arriving through our DERP must get replies despite an unreachable advertised home.

package scenario

import (
	"context"
	"fmt"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "learned-derp-route", nodes: 2, blocked: [][2]int{{0, 1}}, run: bodyRun(withAddresses(learnedDERPRoute))})
}

func learnedDERPRoute(r scenarioRun) error {
	nodes := r.nodes
	var keys [2]key.NodePublic
	for i, n := range nodes {
		var err error
		keys[i], err = n.nodeKey(r.ctx)
		if err != nil {
			return err
		}
	}
	peer := r.t.control.Node(keys[1]).Clone()
	peer.HomeDERP, peer.Endpoints = 2, nil
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: r.t.control.DERPMap.Regions[1],
		2: {RegionID: 2, RegionCode: "unreachable", NoMeasureNoHome: true, Nodes: []*tailcfg.DERPNode{{
			Name: "dead", RegionID: 2, HostName: bridgeIP, IPv4: bridgeIP, IPv6: "none", DERPPort: 1, STUNPort: -1,
		}}},
	}}
	if !r.t.control.AddRawMapResponse(keys[0], &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{peer}, DERPMap: dm}) {
		return fmt.Errorf("inject peer's unreachable home")
	}
	waitCtx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		s, err := nodes[0].status(waitCtx)
		if err != nil {
			return false, err
		}
		return s.Peer[keys[1].String()] != nil && s.Peer[keys[1].String()].Relay == "unreachable", nil
	}); err != nil {
		return err
	}
	// Node1 dials node0's real home. Node0 must reply through that learned route.
	pingCtx, stop := context.WithTimeout(r.ctx, 15*time.Second)
	defer stop()
	err := sys.InNetns(pingCtx, nodes[1].netns(), "ping", "-c", "5", "-W", "2", r.addresses[0]).Run()
	r.record("learned-derp-route.kernel-ping", err == nil)
	return err
}
