// Exercise app DNS routing, magic addresses and automatic PeerAPI registration.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"subscale/harness/sys"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
)

func conn25ClientDNS(r scenarioRun, keys [2]key.NodePublic, host string, check conn25TrafficCheck) error {
	upstream, err := r.t.serveDNS("0", conn25DNSAnswer)
	if err != nil {
		return err
	}
	config := *r.t.control.DNSConfig
	config.Resolvers = []*dnstype.Resolver{{Addr: upstream}}
	if !r.t.control.AddRawMapResponse(keys[1], &tailcfg.MapResponse{DNSConfig: &config}) {
		return fail("conn25: install connector DNS resolver")
	}
	if err := conn25Peer(r, host, conn25PeerCase{
		"connector DNS ready", "GET", "/dns-query?q=external.test&app=example", "", "[\"192.0.2.90\"]\n", 200,
	}); err != nil {
		return err
	}
	for _, query := range []struct {
		name, kind, answer string
	}{
		{"external.test", "A", "198.19.0.1"},
		{"external.test", "A", "198.19.0.1"},
		{"child.external.test", "A", "192.0.2.90"},
		{"child.unused.test", "A", "192.0.2.80"},
		{"sub.example.test", "AAAA", "fd00:1::"},
		{"sub.example.test", "TXT", ""},
		{"sub.example.test", "HTTPS", `1 . alpn="h2"`},
	} {
		ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
		var lines []string
		err := sys.WaitFor(ctx, func() (bool, error) {
			var err error
			lines, err = magicDNSQuery(ctx, r.nodes[0], "100.100.100.100", "+notcp", [2]string{query.name, query.kind})
			if err != nil || !slices.Contains(lines, "status: NOERROR") {
				return false, nil
			}
			if query.answer == "" {
				return len(lines) == 2, nil
			}
			return len(lines) == 3 && slices.Contains(lines, fmt.Sprintf("%s. 30 IN %s %s", query.name, query.kind, query.answer)), nil
		})
		cancel()
		if err != nil {
			return fail("conn25 DNS %s %s: got %v, want %q (%v)", query.name, query.kind, lines, query.answer, err)
		}
		r.record(query.name+" "+query.kind, lines)
	}
	if err := conn25ClientMappings(r, keys); err != nil {
		return err
	}
	return conn25Traffic(r, keys, check)
}

func conn25DNSAnswer(msg *dnsmessage.Message, _ bool) bool {
	q := msg.Questions[0]
	header := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30}
	switch q.Type {
	case dnsmessage.TypeAAAA:
		target := dnsmessage.MustNewName("target.test.")
		msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.CNAMEResource{CNAME: target}})
		header.Name = target
		msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0x0d, 0xb8, 15: 0x90}}})
	case dnsmessage.TypeTXT:
		msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.TXTResource{TXT: []string{"connector"}}})
	case dnsmessage.TypeHTTPS:
		service := dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
			Priority: 1, Target: dnsmessage.MustNewName("."),
		}}
		service.SetParam(dnsmessage.SVCParamALPN, []byte{2, 'h', '2'})
		service.SetParam(dnsmessage.SVCParamIPv4Hint, []byte{192, 0, 2, 90})
		service.SetParam(dnsmessage.SVCParamIPv6Hint, []byte{0x20, 1, 0x0d, 0xb8, 15: 0x90})
		msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: header, Body: &service})
	default:
		msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 90}}})
	}
	return true
}

func conn25ClientMappings(r scenarioRun, keys [2]key.NodePublic) error {
	for i, want := range []string{
		`"destinationIP":"192.0.2.90","magicIP":"198.19.0.1","transitIP":"198.18.0.1"`,
		`"destinationIP":"192.0.2.90","transitIP":"198.18.0.1"`,
	} {
		ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
		var body string
		err := sys.WaitFor(ctx, func() (bool, error) {
			var err error
			body, err = r.nodes[i].localAPI(ctx, "/localapi/v0"+conn25StatePath)
			return err == nil && strings.Contains(body, want) && strings.Contains(body, `"transitIP":"fe80:25::1"`), nil
		})
		if err != nil {
			cancel()
			return fail("conn25 client allocation and registration node%d: %s (%v)", i, body, err)
		}
		msg, err := c2nSend(ctx, r.t, keys[i], c2nCase{method: "GET", target: conn25StatePath})
		cancel()
		if err != nil {
			return err
		}
		if msg["status"] != 200 || msg["body"] != body {
			return fail("conn25 allocations node%d c2n: got %v, want %s", i, msg, body)
		}
		// Expiry depends on when each variant issues its DNS queries.
		var state map[string]any
		decoder := json.NewDecoder(strings.NewReader(body))
		decoder.UseNumber()
		if err := decoder.Decode(&state); err != nil {
			return err
		}
		removeConn25Expiry(state)
		r.record(fmt.Sprintf("allocations node%d", i), state)
	}
	return nil
}

func removeConn25Expiry(value any) {
	switch value := value.(type) {
	case map[string]any:
		delete(value, "expiresAt")
		for _, child := range value {
			removeConn25Expiry(child)
		}
	case []any:
		for _, child := range value {
			removeConn25Expiry(child)
		}
	}
}
