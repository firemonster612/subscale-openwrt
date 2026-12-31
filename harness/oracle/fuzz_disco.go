// Discovery oracles cover all fields of every pinned message type.

package oracle

import (
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"net/netip"
	"time"

	"go4.org/mem"
	"golang.org/x/crypto/nacl/box"
	"tailscale.com/disco"
	"tailscale.com/types/key"
)

const (
	fieldEndpoints  fieldName = "endpoints"
	fieldGeneration fieldName = "generation"
	fieldPacket     fieldName = "packet"
	fieldRelay      fieldName = "relay"
	fieldShared     fieldName = "shared"
	fieldType       fieldName = "type"
)

const discoMaxEndpoints = 64 // DISCO_MAX_ENDPOINTS in disco.h (TestLimitsMatchC)

func discoUint32(r *rand.Rand) uint32 {
	switch r.Intn(4) {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return ^uint32(0)
	default:
		return r.Uint32()
	}
}

func discoUint64(r *rand.Rand) uint64 {
	switch r.Intn(7) {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return 1 << 63 // Minimum signed duration.
	case 3:
		return 1<<63 - 1
	case 4:
		return ^uint64(0)
	default:
		return r.Uint64()
	}
}

func discoRelayFields(r *rand.Rand, typ byte) string {
	raw := randBytes(r, 124)
	switch r.Intn(8) {
	case 0:
		clear(raw)
	case 1:
		for i := range raw {
			raw[i] = 0xff
		}
	}
	switch typ {
	case 4, 5, 6:
		binary.BigEndian.PutUint32(raw, discoUint32(r))
		binary.BigEndian.PutUint32(raw[4:], discoUint32(r))
	case 7, 9:
		binary.BigEndian.PutUint64(raw[96:], discoUint64(r))
		binary.BigEndian.PutUint32(raw[104:], discoUint32(r))
		binary.BigEndian.PutUint64(raw[108:], discoUint64(r))
		binary.BigEndian.PutUint64(raw[116:], discoUint64(r))
	}
	return hex.EncodeToString(raw)
}

func discoFields(r *rand.Rand, maxEndpoints int) fields {
	typ := byte(1 + r.Intn(9))
	pad := make([]byte, 4)
	binary.BigEndian.PutUint32(pad, uint32(r.Intn(257)))
	node := randomHex(r, 32)
	if oneIn(r, 3) {
		node = hex.EncodeToString(make([]byte, 32))
	}
	count := 1 + r.Intn(33)
	if typ == 3 && oneIn(r, 8) {
		count = 0
	}
	if oneIn(r, 64) {
		switch typ {
		case 3:
			count = (65507 - 80) / 18
		case 1:
			maxpad := 65507 - 92
			if node != hex.EncodeToString(make([]byte, 32)) {
				maxpad -= 32
			}
			binary.BigEndian.PutUint32(pad, uint32(maxpad))
		}
	}
	count = min(count, maxEndpoints)
	if typ == 7 || typ == 9 {
		counts := [...]int{0, 1, discoMaxEndpoints, discoMaxEndpoints + 1, count, count}
		count = counts[r.Intn(len(counts))]
	}
	eps := randBytes(r, count*18)
	for i := 0; i < len(eps); i += 18 {
		if oneIn(r, 2) {
			clear(eps[i : i+10])
			eps[i+10] = 255
			eps[i+11] = 255
		}
		switch r.Intn(4) {
		case 0:
			binary.BigEndian.PutUint16(eps[i+16:], 0)
		case 1:
			binary.BigEndian.PutUint16(eps[i+16:], 1)
		case 2:
			binary.BigEndian.PutUint16(eps[i+16:], 65535)
		}
	}
	generation := make([]byte, 4)
	binary.BigEndian.PutUint32(generation, discoUint32(r))
	return fields{values: fieldValues{
		fieldType:       hex.EncodeToString([]byte{typ}),
		fieldTxid:       randomHex(r, 12),
		fieldNode:       node,
		fieldRelay:      discoRelayFields(r, typ),
		fieldGeneration: hex.EncodeToString(generation),
		fieldPadding:    hex.EncodeToString(pad),
		fieldEndpoints:  hex.EncodeToString(eps),
	}}
}
func discoMessage(f fields) disco.Message {
	raw := unhex(f.get(fieldRelay))
	pub := func(b []byte) key.DiscoPublic { return key.DiscoPublicFromRaw32(mem.B(b[:32])) }
	var txid [12]byte
	copy(txid[:], unhex(f.get(fieldTxid)))
	var endpoints []netip.AddrPort
	eps := unhex(f.get(fieldEndpoints))
	for len(eps) > 0 {
		var ip [16]byte
		copy(ip[:], eps[:16])
		endpoints = append(endpoints, netip.AddrPortFrom(netip.AddrFrom16(ip).Unmap(), binary.BigEndian.Uint16(eps[16:18])))
		eps = eps[18:]
	}
	generation := binary.BigEndian.Uint32(unhex(f.get(fieldGeneration)))
	common := disco.BindUDPRelayEndpointCommon{VNI: binary.BigEndian.Uint32(raw), Generation: binary.BigEndian.Uint32(raw[4:]), RemoteKey: pub(raw[8:])}
	copy(common.Challenge[:], raw[40:72])
	relay := disco.UDPRelayEndpoint{
		ServerDisco:         pub(raw),
		ClientDisco:         [2]key.DiscoPublic{pub(raw[32:]), pub(raw[64:])},
		LamportID:           binary.BigEndian.Uint64(raw[96:]),
		VNI:                 binary.BigEndian.Uint32(raw[104:]),
		BindLifetime:        time.Duration(binary.BigEndian.Uint64(raw[108:])),
		SteadyStateLifetime: time.Duration(binary.BigEndian.Uint64(raw[116:])),
		AddrPorts:           endpoints,
	}
	switch unhex(f.get(fieldType))[0] {
	case 1:
		return &disco.Ping{
			TxID:    txid,
			NodeKey: key.NodePublicFromRaw32(mem.B(unhex(f.get(fieldNode)))),
			Padding: int(binary.BigEndian.Uint32(unhex(f.get(fieldPadding)))),
		}
	case 2:
		return &disco.Pong{TxID: txid, Src: endpoints[0]}
	case 3:
		return &disco.CallMeMaybe{MyNumber: endpoints}
	case 4:
		return &disco.BindUDPRelayEndpoint{BindUDPRelayEndpointCommon: common}
	case 5:
		return &disco.BindUDPRelayEndpointChallenge{BindUDPRelayEndpointCommon: common}
	case 6:
		return &disco.BindUDPRelayEndpointAnswer{BindUDPRelayEndpointCommon: common}
	case 7:
		return &disco.CallMeMaybeVia{UDPRelayEndpoint: relay}
	case 8:
		return &disco.AllocateUDPRelayEndpointRequest{ClientDisco: [2]key.DiscoPublic{pub(raw), pub(raw[32:])}, Generation: generation}
	case 9:
		return &disco.AllocateUDPRelayEndpointResponse{Generation: generation, UDPRelayEndpoint: relay}
	}
	panic("message type")
}

// Mutate lengths, versions, types and payload bytes, including ignored fields.

// Exercise the relay decoders' minimum lengths, trailing bytes and version rules.
func mutateRelay(r *rand.Rand, b []byte) []byte {
	switch r.Intn(8) {
	case 0:
		return b[:len(b)-1]
	case 1:
		return append(b, byte(r.Intn(256)))
	case 2:
		b[1] = 1
	case 3:
		b[1] = 255
	case 4:
		b[1] = byte(1 + r.Intn(255))
		return b[:2]
	case 5:
		return mutateCodec(r, b)
	}
	return b
}

func discoRelayOverLimit(m disco.Message) bool {
	switch m := m.(type) {
	case *disco.CallMeMaybeVia:
		return len(m.AddrPorts) > discoMaxEndpoints
	case *disco.AllocateUDPRelayEndpointResponse:
		return len(m.AddrPorts) > discoMaxEndpoints
	}
	return false
}

func init() {
	registerOp(oracleOp{
		name:        "disco_marshal",
		requestKeys: []fieldName{fieldEndpoints, fieldGeneration, fieldNode, fieldPacket, fieldPadding, fieldRelay, fieldShared, fieldTxid, fieldType},
		generate: func(r *rand.Rand) fields {
			f := discoFields(r, discoMaxEndpoints)
			var shared [32]byte
			copy(shared[:], randBytes(r, 32))
			var nonce [24]byte
			copy(nonce[:], randBytes(r, 24))
			sender := randBytes(r, 32)
			packet := append([]byte(disco.Magic), sender...)
			packet = append(packet, nonce[:]...)
			packet = box.SealAfterPrecomputation(packet, discoMessage(f).AppendMarshal(nil), &nonce, &shared)
			f.set(fieldShared, hex.EncodeToString(shared[:]))
			f.set(fieldPacket, hex.EncodeToString(packet))
			return f
		},
		reference: func(f fields) fields {
			m := discoMessage(f)
			if discoRelayOverLimit(m) {
				return fail("limit")
			}
			return encoded(m.AppendMarshal(nil))
		},
	})
	registerOp(oracleOp{
		name:        "disco_parse",
		requestKeys: []fieldName{fieldHex},
		generate: func(r *rand.Rand) fields {
			b := discoMessage(discoFields(r, (65507-80)/18)).AppendMarshal(nil)
			if b[0] >= byte(disco.TypeBindUDPRelayEndpoint) {
				b = mutateRelay(r, b)
			} else if oneIn(r, 4) {
				if oneIn(r, 3) {
					b[1] = byte(1 + r.Intn(255))
				} else if len(b) < 65000 {
					b = mutateCodec(r, b)
				} else {
					flip(r, b)
				}
			}
			return encoded(b)
		},
		reference: func(f fields) fields {
			m, err := disco.Parse(unhex(f.get(fieldHex)))
			if err != nil {
				return fail("invalid")
			}
			if discoRelayOverLimit(m) {
				return fail("limit")
			}
			if m, ok := m.(*disco.CallMeMaybe); ok {
				m.MyNumber = m.MyNumber[:min(len(m.MyNumber), discoMaxEndpoints)]
			}
			// Re-marshalling is a canonical dump of all parsed fields, including padding.
			return encoded(m.AppendMarshal(nil))
		},
	})
}
