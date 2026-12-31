// Generate random MapResponse sequences for the netmap_apply op; see
// fuzz_netmap_summary.go for the reference and its summary format.

package oracle

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"time"

	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
)

func init() {
	registerOp(oracleOp{
		name:        "netmap_apply",
		requestKeys: []fieldName{fieldHex, fieldMem},
		generate:    generateNetmap,
		reference:   referenceNetmap,
	})
}

func netmapTime(r *rand.Rand) time.Time {
	if oneIn(r, 5) {
		return time.Time{}
	}
	offset := (r.Intn(49) - 24) * 30 * 60
	return time.Unix(1600000000+int64(r.Intn(200000000)), int64(r.Intn(1000000000))).In(time.FixedZone("", offset))
}

func netmapEndpoints(r *rand.Rand) []netip.AddrPort {
	var out []netip.AddrPort
	for range r.Intn(6) {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(r.Intn(256))})
		if oneIn(r, 2) {
			ip = netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
				byte(r.Intn(256)), byte(r.Intn(256))})
			if oneIn(r, 5) {
				ip = ip.WithZone("eth0")
			}
		}
		out = append(out, netip.AddrPortFrom(ip, uint16(r.Intn(65536))))
	}
	return out
}

func netmapNode(r *rand.Rand, id tailcfg.NodeID) *tailcfg.Node {
	var raw [32]byte
	r.Read(raw[:])
	n := &tailcfg.Node{
		ID:        id,
		StableID:  tailcfg.StableNodeID(fmt.Sprintf("n-%d", id)),
		Name:      fmt.Sprintf("node-%d-%d.example.ts.net.", id, r.Int63()),
		User:      tailcfg.UserID(1 + r.Intn(6)),
		Key:       key.NodePublicFromRaw32(mem.B(raw[:])),
		KeyExpiry: netmapTime(r),
		Addresses: []netip.Prefix{
			netip.MustParsePrefix(fmt.Sprintf("100.64.0.%d/32", 1+id%250)),
			netip.MustParsePrefix(fmt.Sprintf("fd7a:115c:a1e0::%x/128", int64(id))),
		},
		Endpoints:           netmapEndpoints(r),
		HomeDERP:            tailcfg.DERPRegionID(r.Intn(1000)),
		MachineAuthorized:   oneIn(r, 2),
		Expired:             oneIn(r, 5),
		IsWireGuardOnly:     oneIn(r, 5),
		Cap:                 tailcfg.CapabilityVersion(r.Intn(150)),
		UnsignedPeerAPIOnly: oneIn(r, 4),
	}
	r.Read(raw[:])
	n.DiscoKey = key.DiscoPublicFromRaw32(mem.B(raw[:]))
	if oneIn(r, 3) {
		n.Sharer = tailcfg.UserID(1 + r.Intn(6))
	}
	if oneIn(r, 2) {
		n.AllowedIPs = slices.Clone(n.Addresses)
		if oneIn(r, 2) {
			n.AllowedIPs = append(n.AllowedIPs, netip.MustParsePrefix("10.23.0.0/16"))
			n.PrimaryRoutes = []netip.Prefix{netip.MustParsePrefix("10.23.0.0/16")}
		}
	}
	if oneIn(r, 3) {
		//lint:ignore SA1019 The pinned wire-format oracle must generate and compare this legacy field.
		n.LegacyDERPString = fmt.Sprintf("127.3.3.40:%d", 1+r.Intn(1000))
		n.HomeDERP = 0
	}
	if !oneIn(r, 4) {
		n.Hostinfo = (&tailcfg.Hostinfo{
			Hostname:      fmt.Sprintf("host-%d", id),
			OS:            "linux",
			OSVersion:     "6.12\n\"<>&\u0000",
			NetInfo:       &tailcfg.NetInfo{PreferredDERP: tailcfg.DERPRegionID(r.Intn(1000))},
			Services:      []tailcfg.Service{{Proto: "tcp", Port: uint16(r.Intn(65536))}},
			FrontendLogID: fmt.Sprintf("frontend-%d", r.Int63()),
		}).View()
	}
	if !oneIn(r, 3) {
		n.Online = new(oneIn(r, 2))
	}
	if !oneIn(r, 3) {
		n.LastSeen = new(netmapTime(r))
	}
	for range r.Intn(4) {
		n.Tags = append(n.Tags, fmt.Sprintf("tag:group-%d", r.Intn(10)))
	}
	return n
}

func netmapProfiles(r *rand.Rand) []tailcfg.UserProfile {
	var out []tailcfg.UserProfile
	for id := 1; id <= 6; id++ {
		if oneIn(r, 2) {
			out = append(out, tailcfg.UserProfile{
				ID:            tailcfg.UserID(id),
				LoginName:     fmt.Sprintf("user%d@example.org", id),
				DisplayName:   randomJSONText(r),
				ProfilePicURL: "https://example.org/avatar",
				Groups:        []string{"group:a", "group:b"},
			})
		}
	}
	return out
}

func netmapDERP(r *rand.Rand) *tailcfg.DERPMap {
	d := &tailcfg.DERPMap{OmitDefaultRegions: oneIn(r, 2)}
	if oneIn(r, 3) {
		return d // nil Regions must preserve both regions and omitDefaultRegions.
	}
	d.Regions = map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}
	for range r.Intn(5) {
		id := tailcfg.DERPRegionID(1 + r.Intn(20))
		if oneIn(r, 6) {
			d.Regions[id] = nil
			continue
		}
		region := &tailcfg.DERPRegion{
			RegionID:   id,
			RegionCode: fmt.Sprintf("r%d", id),
			RegionName: randomJSONText(r),
			Latitude:   r.Float64()*180 - 90,
			Longitude:  r.Float64()*360 - 180,
			//lint:ignore SA1019 The pinned wire-format oracle must generate and compare this legacy field.
			Avoid:           oneIn(r, 2),
			NoMeasureNoHome: oneIn(r, 2),
		}
		for j := range r.Intn(4) {
			region.Nodes = append(region.Nodes, &tailcfg.DERPNode{
				Name:             fmt.Sprintf("%d%c", id, 'a'+j),
				RegionID:         id,
				HostName:         "derp.example.org",
				CertName:         "cert.example.org",
				IPv4:             "192.0.2.8",
				IPv6:             "2001:db8::8",
				STUNPort:         r.Intn(65537) - 1,
				DERPPort:         r.Intn(65536),
				STUNOnly:         oneIn(r, 2),
				InsecureForTests: oneIn(r, 2),
				STUNTestIP:       "127.0.0.1",
				CanPort80:        oneIn(r, 2),
			})
		}
		d.Regions[id] = region
	}
	return d
}

func netmapDNS(r *rand.Rand) *tailcfg.DNSConfig {
	if oneIn(r, 5) {
		return &tailcfg.DNSConfig{} // Non-nil DNS replaces every previous DNS field.
	}
	resolver := func() *dnstype.Resolver {
		return &dnstype.Resolver{
			Addr:                []string{"1.1.1.1", "https://dns.example.org/query", "[2001:db8::53]:5353"}[r.Intn(3)],
			BootstrapResolution: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")},
			UseWithExitNode:     oneIn(r, 2),
		}
	}
	d := &tailcfg.DNSConfig{Routes: map[string][]*dnstype.Resolver{}, Proxied: oneIn(r, 2), TempCorpIssue13969: "ignored"}
	for range r.Intn(4) {
		d.Resolvers = append(d.Resolvers, resolver())
		d.FallbackResolvers = append(d.FallbackResolvers, resolver())
		d.Domains = append(d.Domains, fmt.Sprintf("d%d.example.org", r.Intn(10)))
		d.CertDomains = append(d.CertDomains, fmt.Sprintf("host%d.example.org", r.Intn(10)))
		//lint:ignore SA1019 The pinned wire-format oracle must generate and compare this legacy field.
		d.Nameservers = append(d.Nameservers, netip.MustParseAddr("8.8.8.8"))
		d.ExitNodeFilteredSet = append(d.ExitNodeFilteredSet, ".example.org")
		d.ExtraRecords = append(d.ExtraRecords, tailcfg.DNSRecord{Name: "extra.example.org.", Type: "TXT", Value: randomJSONText(r)})
		d.Routes[fmt.Sprintf("route%d.example.org", r.Intn(10))] = []*dnstype.Resolver{resolver(), resolver()}
	}
	d.Routes["empty.example.org"] = nil
	return d
}

func generateNetmap(r *rand.Rand) fields {
	first := &tailcfg.MapResponse{
		Node:         netmapNode(r, 100),
		Domain:       "initial.example.org",
		UserProfiles: netmapProfiles(r),
		DERPMap:      netmapDERP(r),
		DNSConfig:    netmapDNS(r),
	}
	for i, n := 0, r.Intn(41); i < n; i++ {
		first.Peers = append(first.Peers, netmapNode(r, tailcfg.NodeID(i+1)))
	}
	responses := []*tailcfg.MapResponse{first}
	if oneIn(r, 4) {
		responses = append(responses, netmapReadd(r, first)...)
	}
	for range r.Intn(9) {
		responses = append(responses, netmapDelta(r, first))
	}
	return encodeNetmapResponses(r, responses)
}

// netmapDelta is a map response after first: self, domain, profile, DERP and DNS updates,
// peer deltas of every form, and now and then a full peer list.
func netmapDelta(r *rand.Rand, first *tailcfg.MapResponse) *tailcfg.MapResponse {
	d := &tailcfg.MapResponse{}
	if oneIn(r, 5) {
		d.Node = netmapNode(r, 100)
	}
	if oneIn(r, 4) {
		d.Domain = []string{"", "new.example.org"}[r.Intn(2)]
	}
	if oneIn(r, 3) {
		d.UserProfiles = netmapProfiles(r)
	}
	if oneIn(r, 3) {
		d.DERPMap = netmapDERP(r)
	}
	if oneIn(r, 3) {
		d.DNSConfig = netmapDNS(r)
	}
	if oneIn(r, 10) {
		d.KeepAlive = true
	}
	for range 1 + r.Intn(5) {
		addNetmapPeerChange(r, d, first)
	}
	// Occasional full maps must preclude all the other peer delta forms.
	if oneIn(r, 12) {
		for i, n := 0, 1+r.Intn(8); i < n; i++ {
			d.Peers = append(d.Peers, netmapNode(r, tailcfg.NodeID(i+1)))
		}
	}
	return d
}

// netmapReadd removes a peer of first, then adds it back as a copy of the peer after it by ID
// that differs only in ID and patchable fields. Patchify must pair a changed peer with the
// stored peer of its own ID, so the re-added peer is new, not a patch of its neighbour.
func netmapReadd(r *rand.Rand, first *tailcfg.MapResponse) []*tailcfg.MapResponse {
	if len(first.Peers) < 2 {
		return nil
	}
	i := r.Intn(len(first.Peers) - 1)
	removed, twin := first.Peers[i].ID, first.Peers[i+1].Clone()
	update := netmapNode(r, removed)
	twin.ID = removed
	twin.Key, twin.DiscoKey, twin.KeyExpiry = update.Key, update.DiscoKey, update.KeyExpiry
	twin.Online, twin.LastSeen = update.Online, update.LastSeen
	return []*tailcfg.MapResponse{
		{PeersRemoved: []tailcfg.NodeID{removed}},
		{PeersChanged: []*tailcfg.Node{twin}},
	}
}

// addNetmapPeerChange adds one peer delta to d: a removal, a change, a patch, an online or
// seen change, or a peer of first changed only in patchable fields.
func addNetmapPeerChange(r *rand.Rand, d, first *tailcfg.MapResponse) {
	id := tailcfg.NodeID(1 + r.Intn(45))
	switch r.Intn(8) {
	case 0:
		d.PeersRemoved = append(d.PeersRemoved, id)
	case 1:
		d.PeersChanged = append(d.PeersChanged, netmapNode(r, id))
	case 2:
		p := &tailcfg.PeerChange{NodeID: id}
		n := netmapNode(r, id)
		if oneIn(r, 2) {
			p.Endpoints = n.Endpoints
		}
		if oneIn(r, 2) {
			p.DERPRegion = n.HomeDERP
			p.Cap = n.Cap
		}
		if oneIn(r, 2) {
			p.Key, p.DiscoKey = &n.Key, &n.DiscoKey
		}
		if oneIn(r, 2) {
			p.Online, p.LastSeen, p.KeyExpiry = n.Online, n.LastSeen, &n.KeyExpiry
		}
		d.PeersChangedPatch = append(d.PeersChangedPatch, p)
	case 3:
		if d.OnlineChange == nil {
			d.OnlineChange = map[tailcfg.NodeID]bool{}
		}
		d.OnlineChange[id] = oneIn(r, 2)
	case 4:
		if d.PeerSeenChange == nil {
			d.PeerSeenChange = map[tailcfg.NodeID]bool{}
		}
		d.PeerSeenChange[id] = oneIn(r, 2)
	case 5, 6, 7:
		if len(first.Peers) == 0 {
			return
		}
		// Reusing nonpatchable fields reaches patchifyPeersChanged.
		n := first.Peers[r.Intn(len(first.Peers))].Clone()
		update := netmapNode(r, n.ID)
		n.Key, n.DiscoKey, n.KeyExpiry = update.Key, update.DiscoKey, update.KeyExpiry
		n.HomeDERP, n.Cap, n.Endpoints = update.HomeDERP, update.Cap, update.Endpoints
		n.Online, n.LastSeen = update.Online, update.LastSeen
		if n.Hostinfo.Valid() && oneIn(r, 2) {
			h := n.Hostinfo.AsStruct()
			switch r.Intn(4) {
			case 0:
				h.NetInfo = &tailcfg.NetInfo{PreferredDERP: tailcfg.DERPRegionID(r.Intn(1000))}
				n.HomeDERP = 0
			case 1:
				h.Services = []tailcfg.Service{{Proto: "tcp", Port: uint16(r.Intn(65536))}}
				n.Endpoints = nil
			case 2:
				h.OSVersion = fmt.Sprintf("6.%d", r.Intn(100))
			default:
				h.FrontendLogID = fmt.Sprintf("frontend-%d", r.Int63())
			}
			n.Hostinfo = h.View()
		}
		d.PeersChanged = append(d.PeersChanged, n)
		if oneIn(r, 2) {
			d.PeersRemoved = append(d.PeersRemoved, n.ID)
		}
		if oneIn(r, 2) {
			d.PeersChangedPatch = append(d.PeersChangedPatch, &tailcfg.PeerChange{
				NodeID:    n.ID,
				Key:       &update.Key,
				Cap:       999,
				Endpoints: netmapEndpoints(r),
				Online:    new(true),
				LastSeen:  new(netmapTime(r)),
			})
		}
	}
}
