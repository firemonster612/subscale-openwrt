// Package oracle generates routable peers and initiation/reply sequences for jailed filtering.
package oracle

import (
	"math/rand"
	"net/netip"

	"tailscale.com/tailcfg"
)

func filterPeers(r *rand.Rand) []*tailcfg.Node {
	peers := []*tailcfg.Node{}
	for i, ip := range filterIPs {
		// Unique, ordinary unicast addresses keep route ownership unambiguous.
		if i != 1 && i != 2 && i != 3 && i != 9 && i != 10 {
			continue
		}
		prefix := netip.PrefixFrom(ip, ip.BitLen())
		peers = append(peers, &tailcfg.Node{ID: tailcfg.NodeID(i + 2), IsJailed: i == 9 || oneIn(r, 2),
			Addresses: []netip.Prefix{prefix}, AllowedIPs: []netip.Prefix{prefix},
			UnsignedPeerAPIOnly: oneIn(r, 40)})
		if oneIn(r, 2) {
			peers[len(peers)-1].CapMap = tailcfg.NodeCapMap{"test:allow": nil}
		}
	}
	if oneIn(r, 2) {
		peers[1].AllowedIPs = append(peers[1].AllowedIPs, netip.MustParsePrefix("100.64.0.0/24"))
	}
	return peers
}

func filterJailedPackets(r *rand.Rand, add func(bool, []byte)) {
	for _, pair := range [][2]int{{0, 1}, {8, 9}} {
		local, peer := filterIPs[pair[0]], filterIPs[pair[1]]
		for _, proto := range []byte{6, 17, 132, 1, 58, 47, 99} {
			incoming := filterPacket(r, proto, peer, local, 1234, 443)
			outgoing := filterPacket(r, proto, local, peer, 443, 1234)
			h := 20
			if local.Is6() {
				h = 40
			}
			if proto == 6 {
				incoming[h+13], outgoing[h+13] = 2, 2
			}
			add(false, incoming)
			add(true, outgoing)
			if proto == 6 {
				incoming[h+13] = 0x12
			}
			add(false, incoming)
		}
	}
}
