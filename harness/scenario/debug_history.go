// Compare deterministic control-driven peer endpoint transitions and streamed snapshots.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func debugHistory(r scenarioRun, n *node) error {
	selfKey, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	peer := r.t.control.Node(selfKey).Clone()
	peer.ID = 9999
	peer.StableID = "debug-peer"
	peer.Key = key.NewNode().Public()
	peer.DiscoKey = key.NewDisco().Public()
	peer.Name = "debug-peer.test."
	peer.Hostinfo = (&tailcfg.Hostinfo{Hostname: "debug-peer", OS: "linux"}).View()
	peer.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.99.99/32")}
	peer.AllowedIPs = peer.Addresses
	peer.Online = new(false)
	peer.HomeDERP = 0
	peer.Endpoints = nil
	// Steps -2 and -1: a peer with no home DERP or endpoints yet, which has no events until
	// its disco key changes. Then it gains a home and an endpoint, and changes both.
	for step := -2; step < 2; step++ {
		peer = peer.Clone()
		switch step {
		case -1:
			peer.DiscoKey = key.NewDisco().Public()
		case 0:
			peer.HomeDERP = 1
			peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:3333")}
		case 1:
			peer.HomeDERP = 2
			peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:4444")}
		}
		applied := peer.DiscoKey.String()
		if len(peer.Endpoints) > 0 {
			applied = peer.Endpoints[0].String()
		}
		if !r.t.control.AddRawMapResponse(selfKey, &tailcfg.MapResponse{Node: debugSelfNode(r.t, selfKey), Peers: []*tailcfg.Node{peer}}) {
			return fmt.Errorf("inject debug peer")
		}
		wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
		err := sys.WaitFor(wait, func() (bool, error) {
			_, body, e := n.localAPIRequest(wait, "GET", "/localapi/v0/peer-by-id?id=9999", "")
			return strings.Contains(body, applied), e
		})
		cancel()
		if err != nil {
			return err
		}
		out, stderr, code, err := n.cli(r.ctx, "debug", "peer-endpoint-changes", "100.64.99.99")
		if err != nil {
			return err
		}
		var history any
		if err := json.Unmarshal([]byte(out), &history); err != nil {
			return fmt.Errorf("history: %d %s %s: %w", code, out, stderr, err)
		}
		r.record("debug.history", map[string]any{"step": step, "exit": code, "events": history, "stderr": stderr})
	}
	return nil
}
