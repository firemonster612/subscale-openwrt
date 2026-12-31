// The filter_verdict request: control maps, the node's local prefixes and a stream of
// packets and map updates, from a random policy and random flows.

package oracle

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"net/netip"

	"tailscale.com/tailcfg"
)

// filterCase accumulates one request. Each map in maps is one uint32 frame; packets holds
// 2 for "apply the next map", or a direction byte, a uint16 length and a packet.
type filterCase struct {
	maps           []byte
	mapCount       uint32
	packets, local bytes.Buffer
}

func (c *filterCase) addRawMap(b []byte) {
	c.maps = appendFrame(c.maps, b)
	c.mapCount++
}

func (c *filterCase) addMap(m *tailcfg.MapResponse) {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	c.addRawMap(b)
}

// applyMap marks where the probe applies the next map.
func (c *filterCase) applyMap() { c.packets.WriteByte(2) }

func (c *filterCase) addPacket(out bool, p []byte) {
	if out {
		c.packets.WriteByte(1)
	} else {
		c.packets.WriteByte(0)
	}
	binary.Write(&c.packets, binary.BigEndian, uint16(len(p)))
	c.packets.Write(p)
}

// filterFlow is one packet's addressing.
type filterFlow struct {
	proto    byte
	src, dst netip.Addr
	sp, dp   uint16
}

func generateFilter(r *rand.Rand) fields {
	var c filterCase
	peers := filterPeers(r)
	peers[0].IsJailed = true
	c.addMap(&tailcfg.MapResponse{Node: &tailcfg.Node{ID: 1}, Peers: peers, PacketFilter: filterRules(r)})
	filterLocals(r, &c.local)
	filterJailedPackets(r, c.addPacket)
	for i, n := 0, 30+r.Intn(50); i < n; i++ {
		if oneIn(r, 8) {
			addFilterUpdate(r, &c)
		}
		addFilterTraffic(r, &c)
	}
	// Rare overflow runs exercise eviction, Get refresh and protocol separation.
	if oneIn(r, 40) {
		src, dst := filterIPs[1], filterIPs[0]
		for i := 0; i < 515; i++ {
			c.addPacket(true, filterPacket(r, 17, dst, src, uint16(i), uint16(i)))
		}
		for _, i := range []uint16{0, 1, 2, 3, 514} {
			c.addPacket(false, filterPacket(r, 17, src, dst, i, i))
		}
	}
	if oneIn(r, 10) {
		addFilterCapCase(r, &c)
	}
	var overflow []byte
	if oneIn(r, 40) {
		overflow = addFilterOverflowCase(r, &c)
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(c.maps), fieldLocal: hex.EncodeToString(c.local.Bytes()),
		fieldPackets: hex.EncodeToString(c.packets.Bytes()), fieldCaps: hex.EncodeToString([]byte{byte(r.Intn(3))}),
		fieldOverflow: hex.EncodeToString(overflow)}}
}

// filterLocals writes some of filterIPs, the first and ninth always, as the node's local
// prefixes: a version byte, a prefix length and 16 address bytes.
func filterLocals(r *rand.Rand, local *bytes.Buffer) {
	for _, ip := range filterIPs {
		if ip != filterIPs[0] && ip != filterIPs[8] && oneIn(r, 3) {
			continue
		}
		bits, version := ip.BitLen(), byte(6)
		if ip.Is4() {
			version = 4
		}
		if oneIn(r, 4) {
			bits = r.Intn(bits + 1)
		}
		prefix := netip.PrefixFrom(ip, bits).Masked()
		local.WriteByte(version)
		local.WriteByte(byte(bits))
		raw := prefix.Addr().As16()
		if ip.Is4() {
			v := prefix.Addr().As4()
			raw = [16]byte{}
			copy(raw[:], v[:])
		}
		local.Write(raw[:])
	}
}

// addFilterUpdate adds a map that changes the policy or the peers, and applies it.
func addFilterUpdate(r *rand.Rand, c *filterCase) {
	m := &tailcfg.MapResponse{}
	var raw []byte
	switch r.Intn(8) {
	case 0:
		m.PacketFilter = filterRules(r)
	case 1:
		m.PacketFilters = map[string][]tailcfg.FilterRule{"a": filterRules(r), "b": filterRules(r)}
	case 2:
		m.PacketFilters = map[string][]tailcfg.FilterRule{"a": nil, "base": filterRules(r)}
	case 3:
		m.PacketFilters = map[string][]tailcfg.FilterRule{"*": nil, "a": filterRules(r)}
	case 4:
		m.KeepAlive = true
		m.PacketFilter = filterRules(r)
	case 5:
		m.PacketFilters = map[string][]tailcfg.FilterRule{}
	case 7:
		m.PeersChanged = filterPeers(r)
	case 6:
		// MapResponse's omitempty would erase an explicit empty base.
		raw = []byte(`{"PacketFilter":[]}`)
	}
	if raw != nil {
		c.addRawMap(raw)
	} else {
		c.addMap(m)
	}
	c.applyMap()
}

// addFilterTraffic adds one random packet, often damaged, and sometimes a fresh outbound
// packet of the same flow with its reply.
func addFilterTraffic(r *rand.Rand, c *filterCase) {
	fl := filterFlow{src: filterIPs[r.Intn(len(filterIPs))], dst: filterIPs[r.Intn(len(filterIPs))]}
	for fl.src.Is4() != fl.dst.Is4() {
		fl.dst = filterIPs[r.Intn(len(filterIPs))]
	}
	fl.proto = []byte{6, 17, 132, 1, 58, 99, 2, 47, 50, 51, 0, 255, 44}[r.Intn(13)]
	ports := []uint16{0, 53, 80, 443, 65535, uint16(r.Intn(65536))}
	fl.sp, fl.dp = ports[r.Intn(len(ports))], ports[r.Intn(len(ports))]
	p := mutateFilterPacket(r, &fl, filterPacket(r, fl.proto, fl.src, fl.dst, fl.sp, fl.dp))
	c.addPacket(oneIn(r, 2), p)
	if oneIn(r, 3) {
		// A reverse reply tests the effect of the preceding outbound packet.
		c.addPacket(true, filterPacket(r, fl.proto, fl.src, fl.dst, fl.sp, fl.dp))
		c.addPacket(false, filterPacket(r, fl.proto, fl.dst, fl.src, fl.dp, fl.sp))
	}
}

// mutateFilterPacket damages p, or rebuilds it for fl with fragments, options, extension
// headers, truncated transport headers or an ICMP error; it may change fl.proto.
func mutateFilterPacket(r *rand.Rand, fl *filterFlow, p []byte) []byte {
	switch r.Intn(14) {
	case 0, 1:
		frag := uint16([]int{0, 1, 9, 10, 50}[r.Intn(5)])
		if fl.src.Is4() {
			if oneIn(r, 2) {
				frag |= 0x2000
			}
			binary.BigEndian.PutUint16(p[6:], frag)
		} else {
			p = append(p[:40], append(make([]byte, 8), p[40:]...)...)
			p[6], p[40] = 44, fl.proto
			binary.BigEndian.PutUint16(p[42:], frag<<3|uint16(r.Intn(2)))
			binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
		}
	case 2:
		// Truncation includes keepalives, short IP and transport headers.
		p = p[:r.Intn(len(p))]
	case 3:
		p[0] = byte(r.Intn(256))
	case 4:
		if fl.src.Is4() {
			// NOP options keep the transport header intact at IHL > 5.
			options := bytes.Repeat([]byte{1}, 4*(1+r.Intn(10)))
			p = append(p[:20], append(options, p[20:]...)...)
			p[0] = 0x40 | byte(5+len(options)/4)
			binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		}
	case 5:
		if fl.src.Is6() {
			// Include chains with Fragment both first and behind other headers.
			for j, count := 0, 2+r.Intn(3); j < count; j++ {
				ext := make([]byte, 8)
				ext[0] = p[6]
				p = append(p[:40], append(ext, p[40:]...)...)
				p[6] = []byte{0, 43, 60, 44}[r.Intn(4)]
			}
			binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
		}
	case 6:
		// Correct IP lengths ensure the transport-size guard is exercised.
		fl.proto = []byte{6, 17, 132}[r.Intn(3)]
		p = filterPacket(r, fl.proto, fl.src, fl.dst, fl.sp, fl.dp)
		limit := map[byte]int{6: 20, 17: 8, 132: 12}[fl.proto]
		if fl.src.Is4() {
			p = p[:20+r.Intn(limit)]
			binary.BigEndian.PutUint16(p[6:], 0x2000)
			binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		} else {
			p = append(p[:40], append(make([]byte, 8), p[40:]...)...)
			p[6], p[40], p[43] = 44, fl.proto, 1
			p = p[:48+r.Intn(limit)]
			binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
		}
	case 7:
		// Quote a coherent invoking UDP datagram in an ICMP error.
		h, icmp, kind := 20, byte(1), byte(3)
		if fl.src.Is6() {
			h, icmp, kind = 40, 58, 1
		}
		inner := filterPacket(r, 17, fl.dst, fl.src, fl.dp, fl.sp)
		binary.BigEndian.PutUint16(inner[h+4:], uint16(len(inner)-h))
		p = filterPacket(r, icmp, fl.src, fl.dst, 0, 0)[:h+8]
		clear(p[h:])
		p[h] = kind
		p = append(p, inner...)
		if fl.src.Is4() {
			binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		} else {
			binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
		}
	}
	return p
}

// addFilterCapCase adds a cap: source rule, which never admits an unsigned peer and does
// not unlock the filter, and a SYN from such a peer.
func addFilterCapCase(r *rand.Rand, c *filterCase) {
	peer := filterPeers(r)[0]
	peer.IsJailed, peer.UnsignedPeerAPIOnly = false, true
	peer.CapMap = tailcfg.NodeCapMap{"test:allow": nil}
	c.addMap(&tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{peer}, PacketFilter: []tailcfg.FilterRule{{
		SrcIPs: []string{"cap:test:allow"}, DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRangeAny}}}}})
	c.applyMap()
	syn := filterPacket(r, 6, peer.Addresses[0].Addr(), filterIPs[0], 1234, 443)
	syn[33] = 2
	c.addPacket(false, syn)
}

// addFilterOverflowCase adds a policy token longer than ours: at the returned map index the
// oracle substitutes its deny-all rules, preserving normal outbound and return-flow
// behavior. "*": null in the same response would also delete the base rule, so it resets
// first.
func addFilterOverflowCase(r *rand.Rand, c *filterCase) []byte {
	allowRule := `{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}`
	c.addRawMap([]byte(`{"PacketFilters":{"*":null}}`))
	c.applyMap()
	c.addRawMap([]byte(`{"PacketFilter":[` + allowRule + `]}`))
	c.applyMap()
	c.local.Write([]byte{4, 32, 100, 64, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	src, dst := filterIPs[1], filterIPs[0]
	syn := filterPacket(r, 6, src, dst, 1234, 443)
	syn[33] = 2
	c.addPacket(false, syn)
	overflow := binary.BigEndian.AppendUint32(nil, c.mapCount)
	// Overflow through either field: the latch must clear only on a complete replacement.
	head, tail := []byte(`{"PacketFilter":[`), []byte(`]}`)
	if oneIn(r, 2) {
		head, tail = []byte(`{"PacketFilters":{"base":[`), []byte(`]}}`)
	}
	large := append(head, `{"SrcIPs":["cap:`...)
	large = append(large, bytes.Repeat([]byte{'x'}, 16*1024)...)
	large = append(large, `"]}`...)
	large = append(large, tail...)
	c.addRawMap(large)
	c.applyMap()
	c.addPacket(false, syn)
	c.addPacket(false, filterPacket(r, 17, src, dst, 1234, 443))
	c.addPacket(true, filterPacket(r, 17, dst, src, 443, 1234))
	c.addPacket(false, filterPacket(r, 17, src, dst, 1234, 443))
	ack := bytes.Clone(syn)
	ack[33] = 0x10
	c.addPacket(false, ack)
	for _, raw := range []string{`{"Domain":"still-overflowed"}`, `{"PacketFilter":null}`, `{"KeepAlive":true,"PacketFilter":[]}`} {
		c.addRawMap([]byte(raw))
		c.applyMap()
		c.addPacket(false, syn)
	}
	if oneIn(r, 2) { // sometimes recover straight from the overflow via the named form
		c.addRawMap([]byte(`{"PacketFilter":[]}`))
		c.applyMap()
		c.addPacket(false, syn)
	}
	// A complete named replacement clears the latch and restores the allow policy.
	c.addRawMap([]byte(`{"PacketFilters":{"*":null,"base":[` + allowRule + `]}}`))
	c.applyMap()
	c.addPacket(false, syn)
	return overflow
}
