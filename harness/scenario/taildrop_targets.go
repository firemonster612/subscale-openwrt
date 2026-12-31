// Compare file-targets with the reference's typed encoder above a LocalAPI piece.

package scenario

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func taildropTargetJSON(r scenarioRun) error {
	n, other := r.nodes[0], r.nodes[1]
	self, err := n.status(r.ctx)
	if err != nil {
		return err
	}
	selfKey, err := self.nodeKey()
	if err != nil {
		return err
	}
	peerKey, err := other.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	peer := r.t.control.Node(peerKey).Clone()
	_, suffix, _ := strings.Cut(self.Self.DNSName, ".")
	peer.Name = "wide-target." + suffix
	peer.AllowedIPs = nil
	peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:1234")}
	peer.Created = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	peer.KeyExpiry = peer.Created.AddDate(20, 0, 0)
	peer.Online = new(true)
	peer.CapMap = tailcfg.NodeCapMap{"example.com/empty": nil, "example.com/example": {tailcfg.RawMessage(`{"a":"<&>"}`)}}
	peer.DataPlaneAuditLogID = "taildrop-audit-log"
	host := peer.Hostinfo.AsStruct()
	host.Hostname = "Other_Name.local"
	const routes = 1000
	host.RoutableIPs = make([]netip.Prefix, routes)
	for i := range host.RoutableIPs {
		host.RoutableIPs[i] = netip.MustParsePrefix(fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:%x/128", i))
	}
	peer.Hostinfo = host.View()
	if !r.t.control.AddRawMapResponse(selfKey, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{peer}}) {
		return fail("inject wide Taildrop target")
	}
	url := ""
	for _, s := range host.Services {
		if s.Proto == "peerapi4" {
			url = "http://" + netip.AddrPortFrom(peer.Addresses[0].Addr(), s.Port).String()
			break
		}
	}
	if url == "" {
		return fail("peer has no peerapi4 service")
	}
	if err := sys.WaitFor(r.ctx, func() (bool, error) {
		st, err := n.status(r.ctx)
		p := st.Peer[peerKey.String()]
		return p != nil && p.DNSName == peer.Name, err
	}); err != nil {
		return fmt.Errorf("waiting for wide Taildrop target: %w", err)
	}
	wantNode := peer.Clone()
	wantNode.AllowedIPs = wantNode.Addresses
	wantNode.InitDisplayNames(suffix)
	want, err := json.Marshal([]apitype.FileTarget{{Node: wantNode, PeerAPIURL: url}})
	if err != nil {
		return err
	}
	if len(want) <= 32768 {
		return fail("wide target only encodes to %d bytes", len(want))
	}
	want = append(want, '\n')
	got, err := n.localAPI(r.ctx, "/localapi/v0/file-targets")
	if err != nil {
		return err
	}
	i := 0
	for i < min(len(want), len(got)) && want[i] == got[i] {
		i++
	}
	if i != len(want) || i != len(got) {
		return fail("wide target JSON differs at byte %d: want %q, got %q", i,
			want[i:min(i+100, len(want))], got[i:min(i+100, len(got))])
	}
	r.record("wide-file-target-routes", routes)
	return nil
}
