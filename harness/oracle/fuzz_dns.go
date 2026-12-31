// Differential MagicDNS answers through production config construction and resolver handlers.

package oracle

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	_ "unsafe" // Test-only access to unexported pinned reference functions.

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/control/controlknobs"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	tsdns "tailscale.com/net/dns"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

const (
	fieldMap   fieldName = "map"
	fieldNow   fieldName = "now"
	fieldPrefs fieldName = "prefs"
	fieldQuery fieldName = "query"
)

// These test-only links keep the oracle in the existing build overlay pipeline.
// No resolver socket is opened: respond and the immediate forwarding failures are sans-IO.
//
//go:linkname dnsConfigForNetmap tailscale.com/ipn/ipnlocal.dnsConfigForNetmap
func dnsConfigForNetmap(*netmap.NetworkMap, map[tailcfg.NodeID]tailcfg.NodeView, ipn.PrefsView, bool, logger.Logf, string) *tsdns.Config

//go:linkname dnsRespond tailscale.com/net/dns/resolver.(*Resolver).respond
func dnsRespond(*resolver.Resolver, []byte) ([]byte, error)

//go:linkname dnsResponseSize tailscale.com/net/dns/resolver.checkResponseSizeAndSetTC
func dnsResponseSize([]byte, []byte, string, logger.Logf) []byte

//go:linkname dnsParserPool tailscale.com/net/dns/resolver.dnsParserPool
var dnsParserPool *sync.Pool

//go:linkname dnsNow tailscale.com/net/dns/resolver.timeNow
var dnsNow func() time.Time

//go:linkname dnsServfail tailscale.com/net/dns/resolver.servfailResponse
func dnsServfail(dnsPacket) (dnsPacket, error)

//go:linkname dnsNXDomain tailscale.com/net/dns/resolver.nxDomainResponse
func dnsNXDomain(dnsPacket) (dnsPacket, error)

type dnsPacket struct {
	bs     []byte
	family string
	//lint:ignore U1000 The linknamed resolver.packet ABI includes this field even when these oracle calls leave it zero.
	addr netip.AddrPort
}

func init() {
	registerOp(oracleOp{
		name:        "dns_answer",
		requestKeys: []fieldName{fieldMap, fieldNow, fieldPrefs, fieldQuery},
		generate:    generateDNS,
		reference:   referenceDNS,
	})
}

func marshalDNSMap(mr *tailcfg.MapResponse) string {
	wire, err := json.Marshal(mr)
	if err != nil {
		panic(fmt.Errorf("marshal DNS oracle map: %w", err))
	}
	return hex.EncodeToString(wire)
}

// dnsPrefs is the dns op's prefs field: two bytes, CorpDNS then AcceptDNS, each 0 or 1.
// test/probe/probe_dns.c reads the same positions (it uses only CorpDNS).
type dnsPrefs struct{ corpDNS, acceptDNS bool }

func (p dnsPrefs) hex() string {
	return hex.EncodeToString([]byte{byte(boolInt(p.corpDNS)), byte(boolInt(p.acceptDNS))})
}

func parseDNSPrefs(field string) dnsPrefs {
	b := unhex(field)
	return dnsPrefs{corpDNS: b[0] != 0, acceptDNS: b[1] != 0}
}

func generateDNS(r *rand.Rand) fields {
	if oneIn(r, 4) {
		return dnsRegression(r)
	}
	d := generateDNSConfig(r)
	mr := &tailcfg.MapResponse{Node: generateDNSNode(r, 1), DNSConfig: d}
	for i := 2; i < 2+r.Intn(10); i++ {
		mr.Peers = append(mr.Peers, generateDNSNode(r, i))
	}
	q := generateDNSQuery(r, mr)
	var now [4]byte
	binary.BigEndian.PutUint32(now[:], r.Uint32())
	return fields{values: fieldValues{
		fieldNow:   hex.EncodeToString(now[:]),
		fieldMap:   marshalDNSMap(mr),
		fieldPrefs: dnsPrefs{corpDNS: r.Intn(2) == 1, acceptDNS: r.Intn(2) == 1}.hex(),
		fieldQuery: hex.EncodeToString(q),
	}}
}

func generateDNSNode(r *rand.Rand, i int) *tailcfg.Node {
	n := &tailcfg.Node{ID: tailcfg.NodeID(i), Name: fmt.Sprintf("node%d.example.ts.net.", i)}
	if oneIn(r, 3) {
		n.Name = strings.Replace(n.Name, "node", "NODE", 1)
		if oneIn(r, 2) {
			n.Name = strings.ToUpper(n.Name)
		}
	}
	if !oneIn(r, 4) {
		n.Addresses = append(n.Addresses, netip.MustParsePrefix(fmt.Sprintf("100.64.0.%d/32", i)))
	}
	if !oneIn(r, 4) {
		n.Addresses = append(n.Addresses, netip.MustParsePrefix(fmt.Sprintf("fd7a:115c:a1e0::%x/128", i)))
	}
	if oneIn(r, 4) {
		n.Name = []string{"", "node2.example.ts.net.", "a.b.example.ts.net.", "node2.other.ts.net.",
			"xn--bcher-kva.example.ts.net.", `escaped\.dot.example.ts.net.`}[r.Intn(6)]
	}
	if oneIn(r, 4) {
		n.Expired = true
	}
	if oneIn(r, 4) {
		n.Addresses = append(n.Addresses, netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("2001:db8::7/128"))
	}
	if oneIn(r, 6) {
		n.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.2/24")}
	}
	n.CapMap = tailcfg.NodeCapMap{}
	for _, cap := range []nodecap.Cap{nodecap.DNSSubdomainResolve, nodecap.MagicDNSPeerAAAA} {
		if oneIn(r, 2) {
			n.CapMap[cap] = nil
		}
	}
	return n
}

func generateDNSConfig(r *rand.Rand) *tailcfg.DNSConfig {
	d := &tailcfg.DNSConfig{Proxied: oneIn(r, 2), Routes: map[string][]*dnstype.Resolver{}, Domains: []string{"example.ts.net", "search.example.org"}}
	resolvers := func() []*dnstype.Resolver {
		var rs []*dnstype.Resolver
		for range r.Intn(4) {
			rs = append(rs, &dnstype.Resolver{Addr: []string{"192.0.2.53", "[2001:db8::53]:5353", "https://dns.example.org/query",
				"1.1.1.1", "8.8.8.8:53", "[2a07:a8c0::ab]:53", "9.9.9.9", "2606:1a40::4"}[r.Intn(8)]})
		}
		return rs
	}
	d.Resolvers = resolvers()
	if oneIn(r, 5) {
		d.Routes["."] = resolvers()
	}
	if oneIn(r, 5) {
		d.Routes["example.ts.net"] = resolvers()
	}
	if oneIn(r, 5) {
		d.Routes["0.64.100.in-addr.arpa"] = resolvers()
	}
	for _, s := range []string{"empty.example.org", "split.example.org", "deep.split.example.org"} {
		d.Routes[s] = resolvers()
	}
	d.Routes["local.example.org"] = nil
	for range r.Intn(6) {
		i := r.Intn(3)
		// Distinct extra-record names use distinct IPs: Go's reverse map
		// otherwise picks an owner in randomized map iteration order.
		d.ExtraRecords = append(d.ExtraRecords, tailcfg.DNSRecord{
			Name:  []string{"extra.example.org", "extra.example.ts.net.", "node2.example.ts.net."}[i],
			Type:  []string{"", "A", "AAAA", "TXT"}[r.Intn(4)],
			Value: []string{fmt.Sprintf("192.0.2.%d", 7+i), fmt.Sprintf("2001:db8::%x", 7+i), "ignored text"}[r.Intn(3)],
		})
	}
	return d
}

func dnsQueryNames(r *rand.Rand, mr *tailcfg.MapResponse) []string {
	names := []string{
		"node1.example.ts.net.",
		"node2.example.ts.net.",
		"node1.",
		"node2.",
		"missing.example.ts.net.",
		"extra.example.org.",
		"extra.example.ts.net.",
		"www.split.example.org.",
		"www.deep.split.example.org.",
		"www.empty.example.org.",
		"missing.local.example.org.",
		"outside.example.",
		"test.onion.",
		"onion.",
		"magicdns.localhost-tailscale-daemon.",
		"192-168-1-2-via-7.",
		"10-0-0-1-via-0xabc.foo.ts.net.",
		"10-0-0-1-via-7.example.org.",
		"1.0.64.100.in-addr.arpa.",
		"2.0.64.100.in-addr.arpa.",
		"99.0.64.100.in-addr.arpa.",
		"100.100.100.100.in-addr.arpa.",
		"b._dns-sd._udp.0.64.100.in-addr.arpa.",
		"sub.node1.example.ts.net.",
		"sub.node2.example.ts.net.",
		"a.b.",
		"xn--bcher-kva.example.ts.net.",
		`escaped\.dot.example.ts.net.`,
		"7.2.0.192.in-addr.arpa.",
		"192-168-1-2-via-7.ts.net.",
		"192-168-1-2-via-7.tailscale.net.",
		".",
	}
	// Long names force real UDP truncation decisions without oversized buffers.
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".example.ts.net."
	if oneIn(r, 5) {
		mr.DNSConfig.ExtraRecords = append(mr.DNSConfig.ExtraRecords, tailcfg.DNSRecord{Name: long, Value: "192.0.2.77"})
	}
	names = append(names, long)
	for _, last := range []int{60, 61} {
		names = append(names, strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", last)+".")
	}
	for _, n := range mr.Peers {
		if n.Name != "" {
			names = append(names, n.Name, "sub."+n.Name)
		}
	}
	// Exercise all raw node addresses, the service address, translated IPv4,
	// and unknown ULA addresses through both forward and reverse query types.
	for _, ip := range []netip.Addr{netip.MustParseAddr("fd7a:115c:a1e0::1"), netip.MustParseAddr("fd7a:115c:a1e0::53"),
		netip.MustParseAddr("fd7a:115c:a1e0::99"), netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:6240:1")} {
		a := ip.As16()
		var arpa strings.Builder
		for i := 15; i >= 0; i-- {
			fmt.Fprintf(&arpa, "%x.%x.", a[i]&15, a[i]>>4)
		}
		names = append(names, arpa.String()+"ip6.arpa.")
	}
	return names
}

func generateDNSQuery(r *rand.Rand, mr *tailcfg.MapResponse) []byte {
	names := dnsQueryNames(r, mr)
	name := names[r.Intn(len(names))]
	if oneIn(r, 2) {
		name = strings.ToUpper(name)
	}
	types := [...]dnsmessage.Type{
		dnsmessage.TypeA,
		dnsmessage.TypeAAAA,
		dnsmessage.TypePTR,
		dnsmessage.TypeALL,
		dnsmessage.TypeTXT,
		dnsmessage.TypeNS,
		dnsmessage.TypeSOA,
		dnsmessage.TypeHINFO,
		dnsmessage.TypeAXFR,
		dnsmessage.TypeCNAME,
		dnsmessage.TypeSRV,
		9824, // unassigned query type
	}
	typ := types[r.Intn(len(types))]
	header := dnsmessage.Header{
		ID:               uint16(r.Intn(65536)),
		RecursionDesired: oneIn(r, 2),
		CheckingDisabled: oneIn(r, 2),
		AuthenticData:    oneIn(r, 2),
		Response:         oneIn(r, 16),
		OpCode:           dnsmessage.OpCode(r.Intn(16)),
	}
	b := dnsmessage.NewBuilder(nil, header)
	b.StartQuestions()
	b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  typ,
		Class: []dnsmessage.Class{dnsmessage.ClassINET, dnsmessage.ClassCHAOS, dnsmessage.ClassANY}[r.Intn(3)],
	})
	if oneIn(r, 2) {
		b.StartAdditionals()
		opt := dnsmessage.ResourceHeader{
			Name:  dnsmessage.MustNewName("."),
			Type:  dnsmessage.TypeOPT,
			Class: dnsmessage.Class([]uint16{0, 1, 64, 128, 512, 1232, 4096, 65535}[r.Intn(8)]),
		}
		if oneIn(r, 4) {
			opt.TTL = 1 << 16
		}
		if oneIn(r, 2) {
			opt.TTL |= 1 << 15
		}
		var opts []dnsmessage.Option
		if oneIn(r, 4) {
			opts = append(opts, dnsmessage.Option{Code: 12, Data: []byte{0, 0, 0, 0}})
		}
		b.OPTResource(opt, dnsmessage.OPTResource{Options: opts})
	}
	q, err := b.Finish()
	if err != nil {
		panic(err)
	}
	if oneIn(r, 8) {
		binary.BigEndian.PutUint16(q[4:6], []uint16{0, 2, 65535}[r.Intn(3)])
	}
	if len(q) > 16 && oneIn(r, 8) {
		// Valid compression points at a name after QTYPE/QCLASS.
		end := 12
		for q[end] != 0 {
			end += int(q[end]) + 1
		}
		end++
		compressed := append([]byte(nil), q[:12]...)
		compressed = append(compressed, 0xc0, 18)
		compressed = append(compressed, q[end:end+4]...)
		compressed = append(compressed, q[12:end]...)
		q = append(compressed, q[end+4:]...)
	}
	if oneIn(r, 2) {
		for i := 12; i < len(q); i++ {
			if q[i] == '\\' {
				q[i] = '.'
				break
			}
		}
	}
	if oneIn(r, 6) {
		// Each malformed case has a fully parsed question before the malformed tail,
		// or fails its question. No stale parser-pool data is used for expectations.
		switch r.Intn(4) {
		case 0:
			q = q[:r.Intn(12)]
		case 1:
			q[12] = 64
		case 2:
			q[12] = 0xc0
			q[13] = 12
		case 3:
			q = q[:len(q)-1]
		}
	}
	return q
}

func referenceDNS(f fields) fields {
	var mr tailcfg.MapResponse
	if err := json.Unmarshal(unhex(f.get(fieldMap)), &mr); err != nil {
		panic(err)
	}
	nm := netmapOf(&mr)
	peers := map[tailcfg.NodeID]tailcfg.NodeView{}
	for _, n := range nm.Peers {
		peers[n.ID()] = n
	}
	prefs := parseDNSPrefs(f.get(fieldPrefs))
	cfg := dnsConfigForNetmap(nm, peers, (&ipn.Prefs{CorpDNS: prefs.corpDNS}).View(), false, logger.Discard, "linux")
	rcfg := resolver.Config{AcceptDNS: prefs.acceptDNS, Hosts: cfg.Hosts, Routes: map[dnsname.FQDN][]*dnstype.Resolver{}}
	for name, rs := range cfg.Routes {
		if len(rs) == 0 {
			rcfg.LocalDomains = append(rcfg.LocalDomains, name)
		} else {
			rcfg.Routes[name] = rs
		}
	}
	sort.Slice(rcfg.LocalDomains, func(i, j int) bool { return rcfg.LocalDomains[i] < rcfg.LocalDomains[j] })
	if len(cfg.DefaultResolvers) > 0 {
		rcfg.Routes["."] = cfg.DefaultResolvers
	}
	dialer := new(tsdial.Dialer)
	dialer.SetNetMon(netmon.NewStatic())
	res := resolver.New(logger.Discard, nil, dialer, new(health.Tracker), new(controlknobs.Knobs))
	defer res.Close()
	res.SetMagicDNSHosts(ipnlocal.OracleDNSHosts(nm))
	if err := res.SetConfig(rcfg); err != nil {
		panic(err)
	}
	old := dnsNow
	now := uint32(1700000000)
	if b := unhex(f.get(fieldNow)); len(b) == 4 {
		now = binary.BigEndian.Uint32(b)
	}
	dnsNow = func() time.Time { return time.Unix(int64(now), 0) }
	defer func() { dnsNow = old }()
	// respond's global parser pool retains Question across header parse failures.
	// Give each independent oracle case a fresh parser, so malformed replies do
	// not accidentally include the question from an unrelated prior case.
	oldPool := dnsParserPool
	dnsParserPool = &sync.Pool{New: oldPool.New}
	defer func() { dnsParserPool = oldPool }()
	q := unhex(f.get(fieldQuery))
	answer, err := dnsRespond(res, q)
	if err == nil {
		return encoded(dnsResponseSize(answer, q, "udp", logger.Discard))
	}
	if err.Error() != "not a Tailscale DNS name" {
		return fail("invalid")
	}
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return fail("invalid")
	}
	question, err := p.Question()
	if err != nil {
		return fail("invalid")
	}
	name, _ := dnsname.ToFQDN(strings.ToLower(question.Name.String()))
	// Forwarder handles service discovery and missing upstreams before any I/O.
	label, rest, _ := strings.Cut(string(name), ".")
	if (label == "b" || label == "db" || label == "r" || label == "dr" || label == "lb") && strings.HasPrefix(rest, "_dns-sd._udp.") {
		packet, err := dnsNXDomain(dnsPacket{bs: q, family: "udp"})
		if err != nil {
			panic(err)
		}
		return encoded(packet.bs)
	}
	rs := res.GetUpstreamResolvers(name)
	if len(rs) == 0 {
		packet, err := dnsServfail(dnsPacket{bs: q, family: "udp"})
		if err != nil {
			panic(err)
		}
		return encoded(packet.bs)
	}
	route := "."
	for suffix := range rcfg.Routes {
		if suffix.Contains(name) && len(suffix) > len(route) {
			route = string(suffix)
		}
	}
	addrs := make([]string, 0, len(rs))
	for _, r := range rs {
		addrs = append(addrs, r.Addr)
	}
	return encoded([]byte("fwd:" + route + ":" + strings.Join(addrs, ",")))
}
