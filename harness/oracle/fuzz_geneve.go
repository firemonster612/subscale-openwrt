package oracle

import (
	"encoding/binary"
	"math/rand"

	"tailscale.com/net/packet"
)

const fieldControl fieldName = "control"

func init() {
	registerOp(oracleOp{
		name:        "geneve",
		requestKeys: []fieldName{fieldControl, fieldHex},
		generate: func(r *rand.Rand) fields {
			const fixed = packet.GeneveFixedHeaderLength
			// Include undersized buffers, the exact header length, and trailing data.
			sizes := [...]int{0, fixed - 1, fixed, fixed, fixed + 1, r.Intn(65)}
			b := randBytes(r, sizes[r.Intn(len(sizes))])
			if len(b) >= fixed {
				// Leave the reserved and option bits random even on boundary headers.
				protocols := [...]uint16{0, 0xffff, packet.GeneveProtocolDisco,
					packet.GeneveProtocolWireGuard, binary.BigEndian.Uint16(b[2:])}
				binary.BigEndian.PutUint16(b[2:], protocols[r.Intn(len(protocols))])
				switch r.Intn(4) {
				case 0:
					clear(b[4:7])
				case 1:
					b[4], b[5], b[6] = 0, 0, 1
				case 2:
					b[4], b[5], b[6] = 0xff, 0xff, 0xff
				}
			}
			f := encoded(b)
			f.set(fieldControl, []string{"00", "01"}[r.Intn(2)])
			return f
		},
		reference: func(f fields) fields {
			h := packet.GeneveHeader{Control: f.get(fieldControl) == "01"}
			if h.Decode(unhex(f.get(fieldHex))) != nil {
				return fail("invalid")
			}
			const fixed = packet.GeneveFixedHeaderLength
			var out [fixed + 8]byte
			if h.Encode(out[:fixed]) != nil {
				return fail("encode")
			}
			decoded := out[fixed:]
			decoded[0] = h.Version
			if h.Control {
				decoded[1] = 1
			}
			binary.BigEndian.PutUint16(decoded[2:], h.Protocol)
			binary.BigEndian.PutUint32(decoded[4:], h.VNI.Get())
			return encoded(out[:])
		},
	})
}
