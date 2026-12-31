// NAT-PMP and PCP reply oracles: the replies a LAN gateway sends the port mapper before any
// authentication, parsed by net/portmapper's unexported parsers.

package oracle

import (
	"encoding/binary"
	"math/rand"
	"net/netip"
	"time"
	"unsafe" // Test-only access to unexported pinned reference functions.

	_ "tailscale.com/net/portmapper" // Links the parsers named below.
)

// pmpResponse, pcpResponse and pcpMapping mirror the unexported net/portmapper types.
type pmpResponse struct {
	OpCode              uint8
	ResultCode          uint16
	SecondsSinceEpoch   uint32
	MappingValidSeconds uint32
	InternalPort        uint16
	ExternalPort        uint16
	PublicAddr          netip.Addr
}

type pcpResponse struct {
	OpCode     uint8
	ResultCode uint8
	Lifetime   uint32
	Epoch      uint32
}

type pcpMapping struct {
	_        unsafe.Pointer    // c
	_        [2]netip.AddrPort // gw, internal
	external netip.AddrPort
	_        [2]time.Time // renewAfter, goodUntil
	epoch    uint32
	nonce    [12]byte
}

//go:linkname pmParsePMP tailscale.com/net/portmapper.parsePMPResponse
func pmParsePMP(pkt []byte) (pmpResponse, bool)

//go:linkname pmParsePCP tailscale.com/net/portmapper.parsePCPResponse
func pmParsePCP(b []byte) (pcpResponse, bool)

//go:linkname pmParsePCPMap tailscale.com/net/portmapper.parsePCPMapResponse
func pmParsePCPMap(resp []byte) (*pcpMapping, error)

func init() {
	registerOp(oracleOp{
		name:        "portmap_pmp_parse",
		requestKeys: []fieldName{fieldHex},
		generate:    generatePMPReply,
		reference:   referencePMPParse,
	})
	registerOp(oracleOp{
		name:        "portmap_pcp_parse",
		requestKeys: []fieldName{fieldHex},
		generate:    generatePCPReply,
		reference:   referencePCPParse,
	})
}

// A NAT-PMP address or mapping reply, or a short or long one, sometimes damaged.
func generatePMPReply(r *rand.Rand) fields {
	lengths := []int{12, 16, r.Intn(24)}
	b := randBytes(r, lengths[r.Intn(len(lengths))])
	if len(b) > 1 && !oneIn(r, 8) {
		b[0] = 0
		b[1] = []byte{128, 129, byte(r.Intn(256))}[r.Intn(3)]
	}
	if len(b) > 3 && oneIn(r, 2) {
		b[2], b[3] = 0, 0
	}
	if len(b) == 12 && oneIn(r, 4) {
		clear(b[8:])
	}
	return encoded(b)
}

// status, op, result, epoch; then for a full reply internal and external ports, lifetime
// and the public address.
func referencePMPParse(f fields) fields {
	b := unhex(f.get(fieldHex))
	res, ok := pmParsePMP(b)
	if !ok {
		if len(b) < 12 || b[0] != 0 {
			return encoded([]byte{0})
		}
		out := []byte{1, res.OpCode}
		out = binary.BigEndian.AppendUint16(out, res.ResultCode)
		return encoded(binary.BigEndian.AppendUint32(out, res.SecondsSinceEpoch))
	}
	out := []byte{2, res.OpCode}
	out = binary.BigEndian.AppendUint16(out, res.ResultCode)
	out = binary.BigEndian.AppendUint32(out, res.SecondsSinceEpoch)
	out = binary.BigEndian.AppendUint16(out, res.InternalPort)
	out = binary.BigEndian.AppendUint16(out, res.ExternalPort)
	out = binary.BigEndian.AppendUint32(out, res.MappingValidSeconds)
	ip := [4]byte{}
	if res.PublicAddr.IsValid() {
		ip = res.PublicAddr.As4()
	}
	return encoded(append(out, ip[:]...))
}

// A PCP ANNOUNCE or MAP reply, or a short one, with an IPv4-mapped or IPv6 external address.
func generatePCPReply(r *rand.Rand) fields {
	lengths := []int{24, 36, 60, r.Intn(70)}
	b := randBytes(r, lengths[r.Intn(len(lengths))])
	if len(b) > 1 && !oneIn(r, 8) {
		b[0] = 2
		b[1] = []byte{128, 129, byte(r.Intn(256))}[r.Intn(3)]
	}
	if len(b) > 3 && oneIn(r, 2) {
		b[3] = 0
	}
	if len(b) >= 60 && oneIn(r, 2) {
		clear(b[44:54])
		b[54], b[55] = 255, 255
	}
	return encoded(b)
}

// status, op, result, lifetime, epoch; then whether parsePCPMapResponse accepts the reply
// and, if so, the external address family, its 16 bytes, port, epoch and nonce.
func referencePCPParse(f fields) fields {
	b := unhex(f.get(fieldHex))
	res, ok := pmParsePCP(b)
	if !ok {
		return encoded([]byte{0})
	}
	out := []byte{2, res.OpCode, res.ResultCode}
	out = binary.BigEndian.AppendUint32(out, res.Lifetime)
	out = binary.BigEndian.AppendUint32(out, res.Epoch)
	m, err := pmParsePCPMap(b)
	if err != nil {
		return encoded(append(out, 0))
	}
	family := byte(6)
	if m.external.Addr().Is4() {
		family = 4
	}
	ip := m.external.Addr().As16()
	out = append(append(out, 1, family), ip[:]...)
	out = binary.BigEndian.AppendUint16(out, m.external.Port())
	out = binary.BigEndian.AppendUint32(out, m.epoch)
	return encoded(append(out, m.nonce[:]...))
}
