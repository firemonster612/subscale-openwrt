// Stateful packet-filter oracle using the real exported Go constructor and mapSession.

package oracle

import (
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"net/netip"

	"github.com/gaissmai/bart"
	"go4.org/netipx"
	"tailscale.com/control/controlclient"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

func init() {
	registerOp(oracleOp{
		name:        "filter_verdict",
		requestKeys: []fieldName{fieldCaps, fieldHex, fieldLocal, fieldOverflow, fieldPackets},
		generate:    generateFilter,
		reference:   referenceFilter,
	})
}

var filterIPs = []netip.Addr{
	netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2"),
	netip.MustParseAddr("100.64.1.3"), netip.MustParseAddr("192.0.2.1"),
	netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.1.2"),
	netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("0.0.0.0"),
	netip.MustParseAddr("fd7a:115c:a1e0::1"), netip.MustParseAddr("fd7a:115c:a1e0::2"),
	netip.MustParseAddr("2001:db8::3"), netip.MustParseAddr("fe80::1"),
	netip.MustParseAddr("ff02::1"), netip.MustParseAddr("::"),
	netip.MustParseAddr("::ffff:100.64.0.1"), netip.MustParseAddr("::ffff:224.0.0.1"),
	netip.MustParseAddr("::ffff:169.254.169.254"),
}

func filterRules(r *rand.Rand) []tailcfg.FilterRule {
	rules := make([]tailcfg.FilterRule, r.Intn(7))
	sets := []string{"*", "100.64.0.0/10", "100.64.0.2-100.64.1.3", "fd7a:115c:a1e0::/48",
		"fd7a:115c:a1e0::1-fd7a:115c:a1e0::ff", "cap:test:allow", "cap:test:deny",
		"0.0.0.0/0", "::/0", "::ffff:100.64.0.1", "100.64.0.1/24", "invalid"}
	for _, ip := range filterIPs {
		sets = append(sets, ip.String())
	}
	protos := []int{1, 2, 6, 17, 58, 99, 132, 47, 50, 51, 4, 44, 255, 0, -1, 256}
	for i := range rules {
		rule := &rules[i]
		for j, n := 0, r.Intn(5); j < n; j++ {
			rule.SrcIPs = append(rule.SrcIPs, sets[r.Intn(len(sets))])
		}
		for j, n := 0, r.Intn(5); j < n; j++ {
			first, last := uint16(0), uint16(65535)
			switch r.Intn(4) {
			case 0:
				first, last = 80, 443
			case 1:
				first, last = 443, 443
			case 2:
				first, last = uint16(r.Intn(65536)), uint16(r.Intn(65536))
			}
			dst := tailcfg.NetPortRange{IP: sets[r.Intn(len(sets))], Ports: tailcfg.PortRange{First: first, Last: last}}
			if oneIn(r, 50) {
				dst.Bits = new(24)
			}
			rule.DstPorts = append(rule.DstPorts, dst)
		}
		for j, n := 0, r.Intn(5); j < n; j++ {
			rule.IPProto = append(rule.IPProto, protos[r.Intn(len(protos))])
		}
		if oneIn(r, 50) {
			rule.SrcBits = []int{24}
		}
		if oneIn(r, 4) {
			rule.CapGrant = []tailcfg.CapGrant{{Dsts: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
				Caps:   []peercap.Cap{peercap.FileSharingTarget},
				CapMap: tailcfg.PeerCapMap{peercap.DebugPeer: []tailcfg.RawMessage{`{"v":1}`}}}}
			rule.DstPorts = nil
		}
	}
	return rules
}

// Build raw packet bytes so the Go and C sides parse exactly the same input.
func filterPacket(r *rand.Rand, proto byte, src, dst netip.Addr, sport, dport uint16) []byte {
	h := 20
	if src.Is6() {
		h = 40
	}
	n := h + 24 + r.Intn(50)
	b := make([]byte, n)
	r.Read(b[h:])
	if h == 20 {
		b[0], b[8], b[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(b[2:], uint16(n))
		s, d := src.As4(), dst.As4()
		copy(b[12:], s[:])
		copy(b[16:], d[:])
	} else {
		b[0], b[6], b[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(b[4:], uint16(n-40))
		s, d := src.As16(), dst.As16()
		copy(b[8:], s[:])
		copy(b[24:], d[:])
	}
	binary.BigEndian.PutUint16(b[h:], sport)
	binary.BigEndian.PutUint16(b[h+2:], dport)
	b[h+12] = 0x50
	b[h+13] = []byte{2, 0x12, 0x10, 4, 0, 0xc2}[r.Intn(6)]
	if proto == 1 || proto == 58 {
		types := []byte{0, 1, 2, 3, 4, 8, 11, 12, 18, 128, 129, 133, 134}
		b[h] = types[r.Intn(len(types))]
		b[h+1] = byte(r.Intn(3))
	}
	return b
}

func referenceFilter(f fields) fields {
	var responses []*tailcfg.MapResponse
	maps := unhex(f.get(fieldHex))
	var lb netipx.IPSetBuilder
	for b := unhex(f.get(fieldLocal)); len(b) >= 18; b = b[18:] {
		var raw [16]byte
		copy(raw[:], b[2:18])
		ip := netip.AddrFrom16(raw)
		if b[0] == 4 {
			ip = netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
		}
		lb.AddPrefix(netip.PrefixFrom(ip, int(b[1])))
	}
	locals, err := lb.IPSet()
	if err != nil {
		panic(err)
	}
	var capTest filter.CapTestFunc
	if f.get(fieldCaps) == "01" {
		capTest = func(src netip.Addr, cap nodecap.Cap) bool {
			raw := src.As16()
			return raw[15]&1 == 0 && cap == "test:allow"
		}
	}
	var current, jailed *filter.Filter
	var peerRoutes bart.Table[bool]
	mapIndex := uint32(0)
	overflow := unhex(f.get(fieldOverflow))
	apply := func() {
		m, rest, ok := cutFrame(maps)
		if !ok {
			panic("missing map")
		}
		maps = rest
		var response tailcfg.MapResponse
		if err := json.Unmarshal(m, &response); err != nil {
			panic(err)
		}
		if len(overflow) == 4 && binary.BigEndian.Uint32(overflow) == mapIndex {
			response = tailcfg.MapResponse{PacketFilter: []tailcfg.FilterRule{},
				PacketFilters: map[string][]tailcfg.FilterRule{"*": nil}}
		}
		mapIndex++
		responses = append(responses, &response)
		nm, err := controlclient.OracleNetmap(responses)
		if err != nil {
			panic(err)
		}
		matches, backendCapTest := ipnlocal.OracleFilterMatches(nm)
		if f.get(fieldCaps) == "02" {
			capTest = backendCapTest
		}
		current = filter.New(matches, capTest, locals, nil, current, logger.Discard)
		jailed = filter.NewShieldsUpFilter(locals, nil, jailed, logger.Discard)
		peerRoutes = bart.Table[bool]{}
		for _, peer := range nm.Peers {
			for _, prefix := range peer.AllowedIPs().All() {
				peerRoutes.Insert(prefix, peer.IsJailed())
			}
		}
	}
	apply()
	verdicts := []byte{}
	for b := unhex(f.get(fieldPackets)); len(b) > 0; {
		direction := b[0]
		b = b[1:]
		if direction == 2 {
			apply()
			continue
		}
		n := binary.BigEndian.Uint16(b)
		b = b[2:]
		var q packet.Parsed
		q.Decode(b[:n])
		b = b[n:]
		selected := current
		ip := q.Src.Addr()
		if direction == 1 {
			ip = q.Dst.Addr()
		}
		if isJailed, _ := peerRoutes.Lookup(ip); isJailed {
			selected = jailed
		}
		verdict := filter.Drop
		if direction == 1 {
			verdict, _ = selected.RunOut(&q, 0)
		} else {
			verdict = selected.RunIn(&q, 0)
		}
		verdicts = append(verdicts, byte(verdict))
	}
	if len(maps) != 0 {
		panic("unused map")
	}
	return encoded(verdicts)
}
