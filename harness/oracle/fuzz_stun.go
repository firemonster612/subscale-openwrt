// STUN oracles exercise internet-facing attribute bounds and address selection.

package oracle

import (
	"encoding/binary"
	"math/rand"
	"net/netip"

	"tailscale.com/net/stun"
)

func stunTx(f fields) (tx stun.TxID) { copy(tx[:], unhex(f.get(fieldTxid))); return }
func stunResponse(r *rand.Rand) fields {
	var tx stun.TxID
	copy(tx[:], randBytes(r, 12))
	var ip [16]byte
	copy(ip[:], randBytes(r, 16))
	if oneIn(r, 8) {
		clear(ip[:10])
		ip[10] = 255
		ip[11] = 255
	}
	addr := netip.AddrFrom16(ip)
	if oneIn(r, 2) {
		addr = netip.AddrFrom4([4]byte(ip[:4]))
	}
	b := stun.Response(tx, netip.AddrPortFrom(addr, uint16(r.Intn(65536))))
	b[24] = byte(r.Intn(256))
	// Exercise mapped fallback, the alternative XOR attribute, and precedence.
	switch r.Intn(4) {
	case 0:
		stunMapped(b)
	case 1:
		binary.BigEndian.PutUint16(b[20:22], 0x8020)
	case 2:
		extraPacket := stun.Response(tx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 2, 3, 4}), uint16(r.Intn(65536))))
		if oneIn(r, 2) {
			stunMapped(extraPacket)
		}
		extra := extraPacket[20:]
		if oneIn(r, 2) {
			b = append(b, extra...)
		} else {
			b = append(append(b[:20:20], extra...), b[20:]...)
		}
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-20))
	}
	// Unknown attributes with random data and nonzero padding are legal.
	if oneIn(r, 2) {
		n := r.Intn(33)
		extra := randBytes(r, 4+(n+3)&^3)
		binary.BigEndian.PutUint16(extra, 0x9999)
		binary.BigEndian.PutUint16(extra[2:], uint16(n))
		b = append(b, extra...)
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-20))
	}
	if oneIn(r, 4) {
		b = mutateCodec(r, b)
	}
	return encoded(b)
}

// Convert Go's XOR response to the legacy MAPPED-ADDRESS attribute.
func stunMapped(b []byte) {
	binary.BigEndian.PutUint16(b[20:22], 1)
	b[26] ^= 0x21
	b[27] ^= 0x12
	mask := append([]byte{0x21, 0x12, 0xa4, 0x42}, b[8:20]...)
	for i := 28; i < len(b); i++ {
		b[i] ^= mask[i-28]
	}
}
func init() {
	registerOp(oracleOp{
		name:        "stun_request",
		requestKeys: []fieldName{fieldTxid},
		generate:    func(r *rand.Rand) fields { return fields{values: fieldValues{fieldTxid: randomHex(r, 12)}} },
		reference:   func(f fields) fields { return encoded(stun.Request(stunTx(f))) },
	})
	registerOp(oracleOp{
		name:        "stun_parse",
		requestKeys: []fieldName{fieldHex},
		generate:    stunResponse,
		reference: func(f fields) fields {
			b := unhex(f.get(fieldHex))
			out := make([]byte, 2)
			if stun.Is(b) {
				out[0] = 1
			}
			tx, addr, err := stun.ParseResponse(b)
			if err != nil {
				return encoded(out)
			}
			out = append(out, make([]byte, 31)...)
			out[1] = 1
			copy(out[2:14], tx[:])
			out[14] = 6
			if addr.Addr().Is4() {
				out[14] = 4
			}
			copy(out[15:], addr.Addr().AsSlice())
			binary.BigEndian.PutUint16(out[31:], addr.Port())
			return encoded(out)
		},
	})
}
