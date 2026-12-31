// Compare DNS diagnostics, including raw formatting, through every CLI/daemon pairing.

package scenario

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/types/dnstype"
)

func init() {
	register(scenarioDef{name: "dns-cli", nodes: 2, setup: dnsCLISetup, acceptDNS: true, matrix: matrixPairings, run: bodyRun(dnsCLI)})
}

var dnsCLIPort = regexp.MustCompile(`10\.99\.0\.1:[0-9]+`)

func dnsCLISetup(r *scenarioRun) error {
	if err := magicDNSSetup(r); err != nil {
		return err
	}
	addr, err := r.t.serveDNS("0", dnsCLIReply)
	if err != nil {
		return err
	}
	r.t.control.DNSConfig.Routes["cli.test"] = []*dnstype.Resolver{{Addr: addr}}
	silent, err := r.t.serveDNS("0", func(*dnsmessage.Message, bool) bool { return false })
	if err != nil {
		return err
	}
	r.t.control.DNSConfig.Routes["refused.cli.test"] = []*dnstype.Resolver{{Addr: addr}, {Addr: silent}}
	return nil
}

func dnsCLIReply(msg *dnsmessage.Message, tcp bool) bool {
	q := msg.Questions[0]
	switch q.Name.String() {
	case "silent.cli.test.":
		return false
	case "refused.cli.test.":
		msg.RCode = dnsmessage.RCodeRefused
	case "truncated.cli.test.":
		msg.Truncated = true
		return !tcp
	case "large.cli.test.", "oversized-udp.cli.test.":
		oversized := q.Name.String() == "oversized-udp.cli.test."
		if oversized && tcp {
			return false
		}
		if !tcp && !oversized {
			msg.Truncated = true
			return true
		}
		txt := strings.Repeat("abc\x00", 63)
		for i := range 240 {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: uint32(i)},
				Body:   &dnsmessage.TXTResource{TXT: []string{txt}},
			})
		}
	case "records.cli.test.":
		target := dnsmessage.MustNewName("target.cli.test.")
		for _, body := range []dnsmessage.ResourceBody{
			&dnsmessage.AResource{A: [4]byte{192, 0, 2, 12}},
			&dnsmessage.AAAAResource{AAAA: [16]byte{0: 0x20, 1: 1, 15: 1}},
			&dnsmessage.CNAMEResource{CNAME: target},
			&dnsmessage.MXResource{MX: target, Pref: 10},
			&dnsmessage.NSResource{NS: target},
			&dnsmessage.PTRResource{PTR: target},
			&dnsmessage.SRVResource{Target: target, Port: 1234, Priority: 5, Weight: 1},
			&dnsmessage.SOAResource{NS: target, MBox: target, Serial: 1, Refresh: 2, Retry: 3, Expire: 4, MinTTL: 5},
			&dnsmessage.TXTResource{TXT: []string{"", "a\x00b", "\x7f", "café", "another chunk"}},
			&dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 12}, {Code: 65000, Data: []byte{0, 1, 255}}}},
			&dnsmessage.SVCBResource{Priority: 1, Target: target, Params: []dnsmessage.SVCParam{
				{Key: dnsmessage.SVCParamALPN, Value: []byte{2, 'h', '2'}}, {Key: 65000},
			}},
			&dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Target: target}},
			&dnsmessage.UnknownResource{Type: dnsmessage.TypeHINFO, Data: []byte{1, 'x', 1, 'y'}},
			&dnsmessage.UnknownResource{Type: dnsmessage.TypeMINFO, Data: []byte{0, 0}},
			&dnsmessage.UnknownResource{Type: dnsmessage.TypeWKS, Data: []byte{192, 0, 2, 12, 6}},
			&dnsmessage.UnknownResource{Type: 65400, Data: []byte{4, 255}},
		} {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30}, Body: body,
			})
		}
	}
	return true
}

func dnsCLI(r scenarioRun) error {
	for _, n := range r.nodes {
		for _, flags := range [][]string{nil, {"--all"}, {"--json"}, {"--all", "--json"}} {
			if err := dnsCLICommand(r, n, append([]string{"dns", "status"}, flags...)...); err != nil {
				return err
			}
		}
		for _, q := range [][]string{
			{"node1.tail.test"},
			{"node1", "AAAA"},
			{"extra.tail.test"},
			{"missing.tail.test"},
			{"answer.split.test"},
			{"external.test"},
			{"2.0.64.100.in-addr.arpa", "PTR"},
			{"node1", "TXT"},
			{"node1", "NS"},
			{"records.cli.test", "ALL"},
			{"large.cli.test", "TXT"},
			{"truncated.cli.test"},
			{"failed.test"},
			{"bad name"},
			{"bad..cli.test"},
			{strings.Repeat("a", 64)},
			{"."},
		} {
			for _, flags := range [][]string{nil, {"--json"}} {
				args := append(append([]string{"dns", "query"}, flags...), q...)
				if err := dnsCLICommand(r, n, args...); err != nil {
					return err
				}
			}
		}
		for _, args := range [][]string{{"dns", "query"}, {"dns", "query", "name", "--json"},
			{"dns", "query", "name", "A", "extra"}, {"dns", "query", "name", "bad"}} {
			if err := dnsCLICommand(r, n, args...); err != nil {
				return err
			}
		}
		if n.index == 1 {
			if err := dnsCLICommand(r, n, "dns", "query", "silent.cli.test"); err != nil {
				return err
			}
			if err := dnsCLICommand(r, n, "dns", "query", "refused.cli.test"); err != nil {
				return err
			}
		}
		for _, q := range []string{
			"node1.tail.test", "answer.split.test", "external.test", "large.cli.test",
			"truncated.cli.test", "oversized-udp.cli.test", "failed.test",
		} {
			code, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/dns-query?name="+q, "")
			if err != nil {
				return err
			}
			var response struct{ Bytes []byte }
			if code != 200 || json.Unmarshal([]byte(body), &response) != nil || len(response.Bytes) < 12 {
				return fail("dns-query response: %d %q", code, body)
			}
			if q == "large.cli.test" && len(response.Bytes) < 60_000 {
				return fail("dns-query large response only wrote %d bytes", len(response.Bytes))
			}
			original := base64.StdEncoding.EncodeToString(response.Bytes)
			response.Bytes[0], response.Bytes[1] = 0, 0
			body = strings.Replace(body, original, base64.StdEncoding.EncodeToString(response.Bytes), 1)
			r.record(fmt.Sprintf("node%d.dns-query-api", n.index),
				map[string]any{"name": q, "status": code, "body": dnsCLIPort.ReplaceAllString(body, "10.99.0.1:12345")})
		}
		for _, path := range []string{"dns-osconfig", "dns-query?name=node1&type=bad"} {
			for _, method := range []string{"GET", "POST", "HEAD"} {
				if err := recordAPI(r, n, method, path, ""); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func dnsCLICommand(r scenarioRun, n *node, args ...string) error {
	out, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	r.record(fmt.Sprintf("node%d.dns-cli", n.index), cliResult{Args: args, Exit: code,
		Stdout: dnsCLIPort.ReplaceAllString(out, "10.99.0.1:12345"),
		Stderr: dnsCLIPort.ReplaceAllString(strings.TrimSpace(stderr), "10.99.0.1:12345")})
	return nil
}
