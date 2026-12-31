package oracle

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
)

// The netip ops compare ParseAddr, ParsePrefix and ParseAddrPort, and String,
// exactly on every input without a NUL byte, valid or not, IPv6 zones and
// IPv4-mapped IPv6 included. Text containing a NUL only has to fail.
func init() {
	ops := []struct {
		name     string
		parse    func(string) (string, error)
		examples []fields
	}{
		{"netip_addr", parseAddrString, textCases(
			"::", "::1", "::c000:201", "::ffff:c000:201", "::FFFF:192.0.2.1%eth0",
			"fe80::a%an-overlong-interface-name", "fe80::1%tun%other", "1:0:2:0:3:0:4:5",
			"1:0:0:2:0:0:3:4", "1.2.3.04", "1.2.3.4%lo", "fe80::1%")},
		{"netip_prefix", parsePrefixString, textCases(
			"0.0.0.0/0", "192.0.2.3/24", "2001:DB8::f/64", "::ffff:192.0.2.1/96",
			"fe80::1%lo/64", "192.0.2.3/033", "::/129")},
		{"netip_addrport", parseAddrPortString, textCases(
			"127.0.0.1:0", "[::]:65535", "[::ffff:192.0.2.1]:53", "[fe80::1%lo]:003",
			"[fe80::1%tun:a]b]:12", "127.0.0.1:+1", "[127.0.0.1]:53", "::1:53", "[::1]:65536")},
	}
	for i, op := range ops {
		registerOp(oracleOp{
			name: op.name, requestKeys: []fieldName{fieldHex}, examples: op.examples,
			generate: func(r *rand.Rand) fields { return randomNetip(r, i) },
			reference: func(f fields) fields {
				s := string(unhex(f.get(fieldHex)))
				// C strings cannot represent embedded NUL, including in an opaque zone.
				if strings.ContainsRune(s, 0) {
					return fail("invalid")
				}
				out, err := op.parse(s)
				if err != nil {
					return fail("invalid")
				}
				return encoded([]byte(out))
			},
		})
	}
}

func parseAddrString(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	return a.String(), err
}

func parsePrefixString(s string) (string, error) {
	p, err := netip.ParsePrefix(s)
	return p.String(), err
}

func parseAddrPortString(s string) (string, error) {
	p, err := netip.ParseAddrPort(s)
	return p.String(), err
}

func randomNetip(r *rand.Rand, kind int) fields {
	raw := [16]byte(randBytes(r, 16))
	var addr netip.Addr
	switch r.Intn(4) {
	case 0:
		addr = netip.AddrFrom4([4]byte(raw[12:]))
	case 1:
		clear(raw[:12])
		raw[10], raw[11] = 255, 255
		addr = netip.AddrFrom16(raw)
	default:
		start := r.Intn(8)
		clear(raw[2*start : 2*(start+r.Intn(9-start))])
		addr = netip.AddrFrom16(raw)
	}
	if addr.Is6() && kind != 1 && oneIn(r, 3) {
		addr = addr.WithZone([]string{"eth0", "5", "test.42", "vlan:20", "other%zone"}[r.Intn(5)])
	}
	text := addr.String()
	if oneIn(r, 3) {
		text = addr.StringExpanded()
	}
	switch kind {
	case 1:
		text = fmt.Sprintf("%s/%d", text, r.Intn(addr.BitLen()+1))
	case 2:
		if addr.Is6() {
			text = "[" + text + "]"
		}
		text = fmt.Sprintf("%s:%d", text, r.Intn(65536))
	}
	if oneIn(r, 10) {
		text = string(mutateCodec(r, []byte(text)))
	}
	return encoded([]byte(text))
}
