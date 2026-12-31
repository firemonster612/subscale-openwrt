// Package oracle compares PROXY v1/v2 encoding with the TCPForward library.
package oracle

import (
	"encoding/binary"
	"math/rand"
	"net"

	proxyproto "github.com/pires/go-proxyproto"
)

func init() {
	registerOp(oracleOp{
		name:        "proxy_protocol",
		requestKeys: []fieldName{fieldHex},
		generate:    generateProxyProtocol,
		reference:   referenceProxyProtocol,
	})
}
func generateProxyProtocol(r *rand.Rand) fields {
	b := randBytes(r, 38)
	b[0] = byte(1 + r.Intn(2))
	b[1] = []byte{4, 6}[r.Intn(2)]
	return encoded(b)
}
func referenceProxyProtocol(f fields) fields {
	b := unhex(f.get(fieldHex))
	n, proto := 16, proxyproto.TCPv6
	if b[1] == 4 {
		n, proto = 4, proxyproto.TCPv4
	}
	h := &proxyproto.Header{Version: b[0], Command: proxyproto.PROXY, TransportProtocol: proto,
		SourceAddr:      &net.TCPAddr{IP: net.IP(b[2 : 2+n]), Port: int(binary.BigEndian.Uint16(b[34:]))},
		DestinationAddr: &net.TCPAddr{IP: net.IP(b[18 : 18+n]), Port: int(binary.BigEndian.Uint16(b[36:]))}}
	data, err := h.Format()
	if err != nil {
		return fail("invalid")
	}
	return encoded(data)
}
