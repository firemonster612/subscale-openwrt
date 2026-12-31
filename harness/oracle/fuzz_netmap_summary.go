// The netmap_apply reference: apply MapResponse sequences with Tailscale's own
// mapSession, exported by a build overlay, and summarize the resulting netmap.
// Summary lines are label:JSON followed by LF. Array columns are defined below.
// Maps sort by key, lists retain order, nil lists normalize to [], and optional
// booleans/timestamps/objects retain null. Keys are 64 hex digits; timestamps are
// RFC3339Nano. Region coordinates are binary64 bit patterns as 16 hex digits.

package oracle

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/netmap"
	"tailscale.com/util/set"
)

func referenceNetmap(f fields) fields {
	if f.get(fieldMem) == "00000040" {
		return fail("overflow")
	}
	var responses []*tailcfg.MapResponse
	for b := unhex(f.get(fieldHex)); len(b) > 0; {
		m, rest, ok := cutFrame(b)
		if !ok {
			return fail("invalid")
		}
		b = rest
		var response tailcfg.MapResponse
		if err := json.Unmarshal(m, &response); err != nil {
			return fail("invalid")
		}
		responses = append(responses, &response)
	}
	nm, err := controlclient.OracleNetmap(responses)
	if err != nil {
		return fail("invalid")
	}
	return encoded([]byte(netmapSummary(nm)))
}

// netmapOf is the NetworkMap a single full MapResponse gives, built field by field. Ops
// that only need the self node, peers, DERP map, DNS and capabilities use it instead of
// OracleNetmap, whose mapSession sorts peers and fills more fields than they compare.
func netmapOf(mr *tailcfg.MapResponse) *netmap.NetworkMap {
	nm := &netmap.NetworkMap{SelfNode: mr.Node.View(), DERPMap: mr.DERPMap, AllCaps: set.Set[nodecap.Cap]{}}
	if mr.DNSConfig != nil {
		nm.DNS = *mr.DNSConfig
	}
	for cap := range mr.Node.CapMap {
		nm.AllCaps.Add(cap)
	}
	for _, p := range mr.Peers {
		nm.Peers = append(nm.Peers, p.View())
	}
	return nm
}

func netmapSummary(nm *netmap.NetworkMap) string {
	var out strings.Builder
	fact := func(label string, value any) {
		b, err := json.Marshal(value)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(&out, "%s:%s\n", label, b)
	}
	fact("domain", nm.Domain)
	var self *tailcfg.Node
	if nm.SelfNode.Valid() {
		self = nm.SelfNode.AsStruct()
	}
	fact("self", netmapNodeSummary(self))
	for _, p := range nm.Peers {
		fact("peer", netmapNodeSummary(p.AsStruct()))
	}
	ids := make([]tailcfg.UserID, 0, len(nm.UserProfiles))
	for id := range nm.UserProfiles {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		u := nm.UserProfiles[id].AsStruct()
		fact("user", []any{u.ID, u.LoginName, u.DisplayName, u.ProfilePicURL, netmapStrings(u.Groups)})
	}
	var derp any
	if d := nm.DERPMap; d != nil {
		regions := []any{}
		for _, id := range d.RegionIDs() {
			r := d.Regions[id]
			nodes := []any{}
			for _, n := range r.Nodes {
				nodes = append(nodes, []any{
					n.Name,
					n.RegionID,
					n.HostName,
					n.CertName,
					n.IPv4,
					n.IPv6,
					n.STUNPort,
					n.STUNOnly,
					n.DERPPort,
					n.InsecureForTests,
					n.STUNTestIP,
					n.CanPort80,
				})
			}
			regions = append(regions, []any{
				id,
				r.RegionID,
				r.RegionCode,
				r.RegionName,
				fmt.Sprintf("%016x", math.Float64bits(r.Latitude)),
				fmt.Sprintf("%016x", math.Float64bits(r.Longitude)),
				//lint:ignore SA1019 The pinned wire-format oracle must generate and compare this legacy field.
				r.Avoid,
				r.NoMeasureNoHome,
				nodes,
			})
		}
		derp = []any{d.OmitDefaultRegions, regions}
	}
	fact("derp", derp)
	d := nm.DNS
	routes, records := []any{}, []any{}
	names := make([]string, 0, len(d.Routes))
	for name := range d.Routes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		routes = append(routes, []any{name, netmapResolverSummary(d.Routes[name])})
	}
	for _, r := range d.ExtraRecords {
		records = append(records, []any{r.Name, r.Type, r.Value})
	}
	fact("dns", []any{
		netmapResolverSummary(d.Resolvers),
		routes,
		netmapResolverSummary(d.FallbackResolvers),
		netmapStrings(d.Domains),
		d.Proxied,
		//lint:ignore SA1019 The pinned wire-format oracle must generate and compare this legacy field.
		netmapStrings(d.Nameservers),
		netmapStrings(d.CertDomains),
		records,
		netmapStrings(d.ExitNodeFilteredSet),
	})
	return out.String()
}

// Node columns: ID, StableID, Name, User, Key, KeyExpiry, DiscoKey, Addresses,
// AllowedIPs, Endpoints, HomeDERP, legacy DERP, Hostinfo[Hostname,OS,OSVersion],
// Online, LastSeen, MachineAuthorized, Expired, Tags, PrimaryRoutes,
// IsWireGuardOnly, Cap, Sharer.
func netmapNodeSummary(n *tailcfg.Node) any {
	if n == nil {
		return nil
	}
	var host, seen any
	if n.Hostinfo.Valid() {
		host = []any{n.Hostinfo.Hostname(), n.Hostinfo.OS(), n.Hostinfo.OSVersion()}
	}
	if n.LastSeen != nil {
		seen = n.LastSeen.Format(time.RFC3339Nano)
	}
	//lint:ignore SA1019 The pinned wire-format oracle must generate and compare this legacy field.
	legacyDERP := n.LegacyDERPString
	return []any{n.ID, n.StableID, n.Name, n.User, n.Key.UntypedHexString(), n.KeyExpiry.Format(time.RFC3339Nano),
		strings.TrimPrefix(n.DiscoKey.String(), "discokey:"), netmapStrings(n.Addresses), netmapStrings(n.AllowedIPs),
		netmapStrings(n.Endpoints), n.HomeDERP, legacyDERP, host, n.Online, seen, n.MachineAuthorized, n.Expired,
		netmapStrings(n.Tags), netmapStrings(n.PrimaryRoutes), n.IsWireGuardOnly, n.Cap, n.Sharer}
}

func netmapStrings[T any](values []T) []string {
	result := make([]string, 0, len(values))
	for _, v := range values {
		result = append(result, fmt.Sprint(v))
	}
	return result
}

func netmapResolverSummary(values []*dnstype.Resolver) []any {
	result := []any{}
	for _, r := range values {
		result = append(result, []any{r.Addr, netmapStrings(r.BootstrapResolution), r.UseWithExitNode})
	}
	return result
}
