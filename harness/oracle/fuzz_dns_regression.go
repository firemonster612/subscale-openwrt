// Named MagicDNS regressions mixed into the seeded DNS oracle.

package oracle

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/dnstype"
)

// The order is part of the seeded stream. Add new regressions at the end.
func dnsRegression(r *rand.Rand) fields {
	cases := [...]struct {
		name   string
		adjust func(*tailcfg.MapResponse, *dnsmessage.Question)
	}{
		{"preserve every label before the tailnet suffix", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			m.Peers[0].Name, q.Name = "a.b.example.ts.net.", dnsmessage.MustNewName("a.b.")
		}},
		{"no short name for a peer outside the tailnet suffix", func(m *tailcfg.MapResponse, _ *dnsmessage.Question) {
			m.Peers[0].Name = "peer.other.ts.net."
		}},
		{"the last peer of a shared name wins the forward lookup", func(m *tailcfg.MapResponse, _ *dnsmessage.Question) {
			addDNSDuplicate(m, []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")})
		}},
		{"a shared name can be overwritten by an addressless peer", func(m *tailcfg.MapResponse, _ *dnsmessage.Question) {
			addDNSDuplicate(m, nil)
		}},
		{"reverse lookup retains the original address owner of a shared name", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			addDNSDuplicate(m, []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")})
			*q = dnsRegressionPTR()
		}},
		{"peer subdomain resolution requires the peer capability", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			m.Peers[0].CapMap = tailcfg.NodeCapMap{nodecap.DNSSubdomainResolve: nil}
			q.Name = dnsmessage.MustNewName("sub.peer.example.ts.net.")
		}},
		{"the local AAAA capability applies to peers", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			m.Node.CapMap = tailcfg.NodeCapMap{nodecap.MagicDNSPeerAAAA: nil}
			q.Name, q.Type = dnsmessage.MustNewName(m.Peers[0].Name), dnsmessage.TypeAAAA
		}},
		{"no PTR record for a nameless peer", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			m.Peers[0].Name = ""
			*q = dnsRegressionPTR()
		}},
		{"no PTR record for a peer subnet", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			m.Peers[0].Addresses[0] = netip.MustParsePrefix("100.64.0.2/24")
			*q = dnsRegressionPTR()
		}},
		{"the root is outside the text-name budget", func(_ *tailcfg.MapResponse, q *dnsmessage.Question) {
			q.Name = dnsmessage.MustNewName(strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
				strings.Repeat("c", 63) + "." + strings.Repeat("d", 61) + ".")
		}},
		{"bare ts.net is not a tailnet suffix", func(_ *tailcfg.MapResponse, q *dnsmessage.Question) {
			q.Name, q.Type = dnsmessage.MustNewName("192-168-1-2-via-7.ts.net."), dnsmessage.TypeAAAA
		}},
		{"bare tailscale.net is not a tailnet suffix", func(_ *tailcfg.MapResponse, q *dnsmessage.Question) {
			q.Name, q.Type = dnsmessage.MustNewName("192-168-1-2-via-7.tailscale.net."), dnsmessage.TypeAAAA
		}},
		{"the local node can resolve its own subdomains", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			m.Node.CapMap = tailcfg.NodeCapMap{nodecap.DNSSubdomainResolve: nil}
			q.Name = dnsmessage.MustNewName("sub.self.example.ts.net.")
		}},
		{"the full peer list fits near the 64 KiB configuration limit", fillDNSPeerList},
		{"match the tailnet suffix case-insensitively", func(m *tailcfg.MapResponse, q *dnsmessage.Question) {
			m.Peers[0].Name, q.Name = "A.B.EXAMPLE.TS.NET.", dnsmessage.MustNewName("a.b.")
		}},
	}
	self := &tailcfg.Node{ID: 1, Name: "self.example.ts.net.", Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	peer := &tailcfg.Node{ID: 2, Name: "peer.example.ts.net.",
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd7a:115c:a1e0::2/128")}}
	mr := &tailcfg.MapResponse{Node: self, Peers: []*tailcfg.Node{peer},
		DNSConfig: &tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.53"}}}}
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("peer."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	c := cases[r.Intn(len(cases))]
	c.adjust(mr, &question)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 123, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		panic(err)
	}
	if err := b.Question(question); err != nil {
		panic(err)
	}
	q, err := b.Finish()
	if err != nil {
		panic(err)
	}
	return fields{caseName: c.name, values: fieldValues{
		fieldMap:   marshalDNSMap(mr),
		fieldPrefs: dnsPrefs{corpDNS: true, acceptDNS: true}.hex(),
		fieldQuery: hex.EncodeToString(q),
	}}
}

func dnsRegressionPTR() dnsmessage.Question {
	return dnsmessage.Question{Name: dnsmessage.MustNewName("2.0.64.100.in-addr.arpa."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}
}

func addDNSDuplicate(m *tailcfg.MapResponse, addresses []netip.Prefix) {
	last := *m.Peers[0]
	last.ID, last.Addresses = 3, addresses
	m.Peers = append(m.Peers, &last)
}

func fillDNSPeerList(m *tailcfg.MapResponse, q *dnsmessage.Question) {
	peer := m.Peers[0]
	m.Peers = nil
	for j := 2; j <= 401; j++ {
		n := *peer
		n.ID, n.Name = tailcfg.NodeID(j), fmt.Sprintf("%059dpeer.example.ts.net.", j)
		m.Peers = append(m.Peers, &n)
	}
	q.Name = dnsmessage.MustNewName(m.Peers[len(m.Peers)-1].Name)
}
