// Compare bounded HPACK decoding with Go across a sequence of header blocks.

package oracle

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/rand"

	"golang.org/x/net/http2/hpack"
)

const fieldLens fieldName = "lens"

func init() {
	registerOp(oracleOp{
		name:        "hpack_decode",
		requestKeys: []fieldName{fieldHex, fieldLens},
		generate:    generateHPACK,
		reference:   referenceHPACK,
	})
}

func generateHPACK(r *rand.Rand) fields {
	var wire, lengths, block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	pool := []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "application/json"}}
	for i := 0; i < 12; i++ {
		pool = append(pool, hpack.HeaderField{
			Name:      string(randBytes(r, r.Intn(24))),
			Value:     string(randBytes(r, r.Intn(100))),
			Sensitive: oneIn(r, 4),
		})
	}
	blocks := 1 + r.Intn(7)
	for b := 0; b < blocks; b++ {
		block.Reset()
		if oneIn(r, 3) {
			enc.SetMaxDynamicTableSize(uint32(r.Intn(4097)))
			if oneIn(r, 3) {
				enc.SetMaxDynamicTableSize(uint32(r.Intn(4097)))
			}
		}
		count := r.Intn(15)
		for i := 0; i < count; i++ {
			if err := enc.WriteField(pool[r.Intn(len(pool))]); err != nil {
				panic(err)
			}
		}
		_ = binary.Write(&lengths, binary.BigEndian, uint32(block.Len()))
		wire.Write(block.Bytes())
	}
	p := wire.Bytes()
	if len(p) > 0 && oneIn(r, 5) {
		p[r.Intn(len(p))] ^= byte(1 << r.Intn(8))
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(p), fieldLens: hex.EncodeToString(lengths.Bytes())}}
}

func referenceHPACK(f fields) fields {
	var out bytes.Buffer
	dec := hpack.NewDecoder(4096, func(h hpack.HeaderField) {
		out.WriteString(h.Name)
		out.WriteByte(0)
		out.WriteString(h.Value)
		out.WriteByte('\n')
	})
	wire, lens := unhex(f.get(fieldHex)), unhex(f.get(fieldLens))
	invalid := fail("invalid")
	if len(lens)%4 != 0 {
		return invalid
	}
	for len(lens) > 0 {
		n := uint64(binary.BigEndian.Uint32(lens))
		lens = lens[4:]
		if n > uint64(len(wire)) {
			return invalid
		}
		if _, err := dec.Write(wire[:n]); err != nil {
			return invalid
		}
		if err := dec.Close(); err != nil {
			return invalid
		}
		wire = wire[n:]
		out.WriteString("--\n")
	}
	if len(wire) != 0 {
		return invalid
	}
	return encoded(out.Bytes())
}
