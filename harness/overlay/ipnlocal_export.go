// Test-only access to production ipnlocal code without starting a backend: c2n dispatch,
// MagicDNS indexes, exit-node suggestion and the packet filter rules.
package ipnlocal

import (
	"bufio"
	"bytes"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tempfork/httprec"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
	"tailscale.com/wgengine/filter"
)

// oracleNodeBackend is a nodeBackend holding nm and its peers, as a netmap update fills it.
func oracleNodeBackend(nm *netmap.NetworkMap) *nodeBackend {
	nb := &nodeBackend{netMap: nm, peers: map[tailcfg.NodeID]tailcfg.NodeView{}, logf: logger.Discard}
	for _, p := range nm.Peers {
		nb.peers[p.ID()] = p
	}
	return nb
}

// OracleC2N answers a c2n payload as feature/c2n does, with an empty backend:
// only /echo and the table's 400 and 405 answers are valid inputs.
func OracleC2N(payload []byte) ([]byte, bool) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(payload)))
	if err != nil {
		return nil, false
	}
	rec := httprec.NewRecorder()
	new(LocalBackend).handleC2N(rec, req)
	var out bytes.Buffer
	rec.Result().Write(&out)
	return out.Bytes(), true
}

type oracleDNSHosts struct{ nb *nodeBackend }

func (h oracleDNSHosts) LookupHost(q dnsname.FQDN) ([]netip.Addr, bool) {
	return h.nb.magicDNSHostAddrs(q)
}
func (h oracleDNSHosts) LookupPTR(ip netip.Addr) (dnsname.FQDN, bool) {
	return h.nb.magicDNSPTR(ip)
}
func (h oracleDNSHosts) SubdomainHost(q dnsname.FQDN) bool {
	return h.nb.magicDNSSubdomainHost(q)
}

// OracleDNSHosts builds the same indexes used by the live resolver hooks.
func OracleDNSHosts(nm *netmap.NetworkMap) resolver.MagicDNSHosts {
	nb := oracleNodeBackend(nm)
	nb.updateNodeByNameLocked()
	nb.updateNodeByAddrLocked()
	return oracleDNSHosts{nb}
}

// OracleExitSuggest runs production selection with deterministic tie breakers.
func OracleExitSuggest(
	nm *netmap.NetworkMap,
	latency map[tailcfg.DERPRegionID]time.Duration,
	previous tailcfg.StableNodeID,
) (apitype.ExitNodeSuggestionResponse, error) {
	nb := oracleNodeBackend(nm)
	selectRegion := func(regions views.Slice[tailcfg.DERPRegionID]) tailcfg.DERPRegionID {
		for _, p := range nm.Peers {
			if nb.PeerIsReachable(nil, p) && p.CapMap().Contains("suggest-exit-node") &&
				tsaddr.ContainsExitRoutes(p.AllowedIPs()) && slices.Contains(regions.AsSlice(), p.HomeDERP()) {
				return p.HomeDERP()
			}
		}
		panic("missing region")
	}
	selectNode := func(nodes views.Slice[tailcfg.NodeView], prefer tailcfg.StableNodeID) tailcfg.NodeView {
		best := nodes.At(0)
		for _, n := range nodes.All() {
			if n.StableID() == prefer {
				return n
			}
			if n.ID() < best.ID() {
				best = n
			}
		}
		return best
	}
	return suggestExitNode(1, latency, nil, nb, previous, selectRegion, selectNode, nil)
}

// OracleFilterMatches returns nm's rules as updateFilterLocked installs them (none when
// they admit a peer marked UnsignedPeerAPIOnly), and the backend's capability test.
func OracleFilterMatches(nm *netmap.NetworkMap) ([]filter.Match, filter.CapTestFunc) {
	nb := oracleNodeBackend(nm)
	nb.updateNodeByAddrLocked()
	b := &LocalBackend{}
	b.currentNodeAtomic.Store(nb)
	if nb.unlockedNodesPermitted(nm.PacketFilter) {
		return nil, b.srcIPHasCapForFilter
	}
	return nm.PacketFilter, b.srcIPHasCapForFilter
}
