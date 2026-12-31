// A tailnet near our peer limit, and one just past it: synthetic peers registered in the
// test control server beside the real nodes.

package scenario

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

const (
	peersLarge = 1000
	// peersLimit is our default NETMAP_MAX_PEERS (src/netmap/netmap.h).
	peersLimit = 1024
	// Synthetic IDs stay clear of the real nodes, which testcontrol numbers len(nodes)+1.
	peersExtraID = 2001
)

func init() {
	register(scenarioDef{name: "peers-1k", nodes: 2, byName: true, setup: syntheticPeers(peersLarge), run: bodyRun(peers1k)})
}

// syntheticPeers is a setup that registers count synthetic peers.
func syntheticPeers(count int) func(*scenarioRun) error {
	return func(r *scenarioRun) error {
		r.addPeers(count)
		return nil
	}
}

// addSyntheticPeers registers count peers without endpoints, numbered from first. Every
// tenth advertises a subnet route. It returns their keys.
func addSyntheticPeers(control *testcontrol.Server, first, count int) []key.NodePublic {
	existing := make(map[key.NodePublic]bool)
	for _, n := range control.AllNodes() {
		existing[n.Key] = true
	}
	for range count {
		control.AddFakeNode()
	}
	var keys []key.NodePublic
	for _, peer := range control.AllNodes() {
		if existing[peer.Key] {
			continue
		}
		id := first + len(keys)
		keys = append(keys, peer.Key)
		ip := netip.AddrFrom4([4]byte{100, 65, byte(id >> 8), byte(id)})
		peer.ID = tailcfg.NodeID(id)
		peer.User = tailcfg.UserID(id)
		peer.Name = fmt.Sprintf("bulk-peer-%d", id)
		peer.StableID = tailcfg.StableNodeID(peer.Name)
		peer.Addresses = []netip.Prefix{netip.PrefixFrom(ip, 32), netip.PrefixFrom(tsaddr.Tailscale4To6(ip), 128)}
		peer.AllowedIPs = peer.Addresses
		hostinfo := &tailcfg.Hostinfo{Hostname: peer.Name, OS: "linux"}
		if id%10 == 0 {
			subnet := netip.AddrFrom4([4]byte{172, 16, byte(id / 10), 0})
			hostinfo.RoutableIPs = []netip.Prefix{netip.PrefixFrom(subnet, 24)}
			control.SetSubnetRoutes(peer.Key, hostinfo.RoutableIPs)
		}
		peer.Hostinfo = hostinfo.View()
		control.UpdateNode(peer)
	}
	return keys
}

// peers1k compares status and a ping at 1000 synthetic peers, then pushes the map past our
// limit and back.
func peers1k(r scenarioRun) error {
	addresses, err := r.ipv4s()
	if err != nil {
		return err
	}
	// A large map reaches the other node a little later, and a ping before it knows the
	// pinged node's DERP home has nowhere to go, in either implementation.
	before := peersLarge + len(r.nodes) - 1
	for _, n := range r.nodes {
		if err := waitPeers(r.ctx, n, time.Minute, "every peer and their DERP homes", func(v nodeStatus) bool {
			return v.BackendState == "Running" && len(v.Peer) == before && v.realHomes() == len(r.nodes)-1
		}); err != nil {
			return err
		}
	}
	for _, n := range r.nodes {
		for _, args := range [][]string{{"status"}, {"status", "--json"}} {
			if _, _, err := r.observe(n, args...); err != nil {
				return err
			}
		}
	}
	for i, n := range r.nodes {
		if _, _, err := r.observe(n, "ping", "-c", "1", "--until-direct=false", addresses[1-i]); err != nil {
			return err
		}
	}
	return peersOverLimit(r)
}

func (s nodeStatus) overLimit() bool {
	return slices.ContainsFunc(s.Health, func(h string) bool {
		return strings.Contains(h, fmt.Sprintf("this client's limit on peers (%d) was exceeded", peersLimit))
	})
}

// realHomes counts the real nodes among the peers whose DERP home is known.
func (s nodeStatus) realHomes() int {
	n := 0
	for _, p := range s.Peer {
		if !strings.HasPrefix(p.HostName, "bulk-peer-") && p.Relay != "" {
			n++
		}
	}
	return n
}

// peersOverLimit adds one peer more than our limit allows. Our daemon keeps the last map,
// warns and retries at its longest backoff; the reference takes the map. Both converge
// when the map shrinks again, which is all the transcript records.
func peersOverLimit(r scenarioRun) error {
	before := peersLarge + len(r.nodes) - 1
	extra := addSyntheticPeers(r.t.control, peersExtraID, peersLimit+1-before)
	var ours []key.NodePublic
	for _, n := range r.nodes {
		if n.impl.daemon != oursImpl {
			if err := waitPeers(r.ctx, n, time.Minute, "the larger map", func(v nodeStatus) bool {
				return len(v.Peer) == peersLimit+1
			}); err != nil {
				return err
			}
			continue
		}
		if err := waitPeers(r.ctx, n, time.Minute, "the peer limit warning", func(v nodeStatus) bool {
			return v.overLimit() && v.BackendState == "Running" && len(v.Peer) == before
		}); err != nil {
			return err
		}
		if text, _, _, err := n.cli(r.ctx, "status"); err != nil || !strings.Contains(text, "limit on peers") {
			return fail("node%d status text lacks the peer limit warning: %v: %s", n.index, err, text)
		}
		k, err := r.t.registeredNodeKey(n)
		if err != nil {
			return err
		}
		ours = append(ours, k)
	}
	// The longest backoff is 15 to 45 seconds; the old loop restarted from 10 ms.
	streams := make([]int, len(ours))
	for i, k := range ours {
		streams[i] = r.t.mapStreams(k)
	}
	if len(ours) > 0 {
		// Observe the control server's map stream count over this real-time backoff window.
		time.Sleep(12 * time.Second)
	}
	for i, k := range ours {
		if polls := r.t.mapStreams(k) - streams[i]; polls > 1 {
			return fail("%d map polls in 12 s past the peer limit, want at most 1", polls)
		}
	}
	for _, k := range extra {
		r.t.control.RemoveNode(k)
	}
	for _, n := range r.nodes {
		var last nodeStatus
		if err := waitPeers(r.ctx, n, 90*time.Second, "the map to shrink", func(v nodeStatus) bool {
			last = v
			return v.BackendState == "Running" && len(v.Peer) == before && !v.overLimit()
		}); err != nil {
			return err
		}
		r.record(fmt.Sprintf("node%d.after-shrink", n.index), map[string]any{
			"BackendState": last.BackendState, "Peers": len(last.Peer)})
	}
	return nil
}
