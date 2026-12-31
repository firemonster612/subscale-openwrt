package oracle

import (
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"tailscale.com/net/dns/resolvconffile"
)

// resolv_conf compares nameserver lines (address, port 53 and scope ID) and
// search lines exactly against resolvconffile.Parse. A malformed nameserver line
// only has to leave the valid lines unchanged.
func init() {
	registerOp(oracleOp{
		name: "resolv_conf", requestKeys: []fieldName{fieldHex},
		examples: textCases(
			"nameserver 192.0.2.53\nsearch example.test\n",
			" # comment\r\n\tnameserver\tFE80::53%lo # scope\r\nsearch a.test. b.test\r\n",
			"nameserver ::FFFF:192.0.2.1\nsearch Example.Test.\n",
			"nameserver 192.0.2.1\nnameserver 2001:0DB8::53\nnameserver fe80::1%12\nsearch a.test",
			"nameserver 192.0.2.53\nnameserver bad-address\nsearch example.test\n",
		),
		generate: randomResolvConf, reference: referenceResolvConf,
	})
}

func randomResolvConf(r *rand.Rand) fields {
	var b strings.Builder
	b.WriteString("# resolver file\n")
	for range 1 + r.Intn(3) {
		ip := fmt.Sprintf("192.0.2.%d", r.Intn(256))
		switch r.Intn(4) {
		case 1:
			ip = fmt.Sprintf("2001:DB8::%X", r.Intn(65536))
		case 2:
			ip = fmt.Sprintf("fe80::%x%%%d", r.Intn(65536), 1+r.Intn(100))
		case 3:
			ip = fmt.Sprintf("::ffff:%s", ip)
		}
		fmt.Fprintf(&b, "\t nameserver\t%s # upstream\r\n", ip)
	}
	if oneIn(r, 10) {
		b.WriteString("nameserver not-an-IP\n")
	}
	b.WriteString("search")
	for range 1 + r.Intn(6) {
		fmt.Fprintf(&b, "\tzone-%x.example.", r.Int31())
	}
	b.WriteString(" # suffixes")
	return encoded([]byte(b.String()))
}

func referenceResolvConf(f fields) fields {
	text := string(unhex(f.get(fieldHex)))
	cfg, err := resolvconffile.Parse(strings.NewReader(text))
	if err != nil {
		// The system resolver skips malformed directives; the library
		// returns an error for the whole file. Check that the generated
		// malformed nameserver has no effect on the valid entries.
		var valid []string
		for line := range strings.SplitSeq(text, "\n") {
			if _, err := resolvconffile.Parse(strings.NewReader(line)); err == nil {
				valid = append(valid, line)
			}
		}
		cfg, err = resolvconffile.Parse(strings.NewReader(strings.Join(valid, "\n")))
		if err != nil {
			panic(err)
		}
	}
	// Compare the shared nameserver/search syntax within the system
	// resolver's fixed capacity. domain, options and fallback DNS belong to
	// the system resolver, outside this Tailscale config parser's API.
	var out strings.Builder
	for _, ip := range cfg.Nameservers {
		scope := 0
		if zone := ip.Zone(); zone != "" {
			scope, err = strconv.Atoi(zone)
			if err != nil {
				ifi, err := net.InterfaceByName(zone)
				if err != nil {
					panic(err)
				}
				scope = ifi.Index
			}
		}
		fmt.Fprintf(&out, "%s %d\n", netip.AddrPortFrom(ip.WithZone(""), 53), scope)
	}
	for _, domain := range cfg.SearchDomains {
		fmt.Fprintln(&out, domain.WithoutTrailingDot())
	}
	return encoded([]byte(out.String()))
}
