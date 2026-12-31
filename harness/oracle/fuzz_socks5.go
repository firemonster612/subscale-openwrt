// Package oracle compares SOCKS5 request parsing and reply bytes with the pinned net/socks5 package.
package oracle

import (
	"encoding/binary"
	"math/rand"
	"strings"

	"tailscale.com/net/socks5"
)

func init() {
	registerOp(oracleOp{
		name:        "socks5_request",
		requestKeys: []fieldName{fieldHex},
		generate:    generateSocks5,
		reference:   func(f fields) fields { return referenceSocks5(f, socks5.OracleRequest) },
	})
	registerOp(oracleOp{
		name:        "socks5_reply",
		requestKeys: []fieldName{fieldHex},
		generate:    generateSocks5,
		reference:   func(f fields) fields { return referenceSocks5(f, socks5.OracleReply) },
	})
}
func generateSocks5(r *rand.Rand) fields {
	p := []byte{5, byte(r.Intn(9)), 0}
	switch r.Intn(3) {
	case 0:
		p = append(p, 1)
		for range 4 {
			p = append(p, byte(r.Intn(256)))
		}
	case 1:
		p = append(p, 4)
		for range 16 {
			p = append(p, byte(r.Intn(256)))
		}
	case 2:
		host := strings.Repeat("a", 1+r.Intn(63)) + ".tail.test"
		p = append(p, 3, byte(len(host)))
		p = append(p, host...)
	}
	p = binary.BigEndian.AppendUint16(p, uint16(r.Intn(65536)))
	if oneIn(r, 4) {
		p = p[:r.Intn(len(p))]
	}
	return encoded(p)
}
func referenceSocks5(f fields, fn func([]byte) ([]byte, error)) fields {
	p, err := fn(unhex(f.get(fieldHex)))
	if err != nil {
		return fail("invalid")
	}
	return encoded(p)
}
