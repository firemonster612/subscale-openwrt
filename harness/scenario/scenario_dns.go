// Resolve through Quad100 in real node namespaces, with an isolated DNS upstream.

package scenario

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "magicdns-idle", nodes: 1, setup: magicDNSSetup, acceptDNS: true, run: bodyRun(magicDNSProbeBody("idle"))},
		scenarioDef{name: "magicdns-checksum", nodes: 1, setup: magicDNSSetup, run: bodyRun(magicDNSProbeBody("checksum"))},
		scenarioDef{name: "magicdns", nodes: 2, setup: magicDNSSetup, acceptDNS: true, prepareNode: magicDNSBaseNode,
			run: bodyRun(func(r scenarioRun) error { return magicDNS(r, magicDNSEnabled) })},
		scenarioDef{name: "magicdns-off", nodes: 2, setup: magicDNSSetup,
			run: bodyRun(func(r scenarioRun) error { return magicDNS(r, magicDNSDisabled) })},
		scenarioDef{name: "magicdns-traffic", nodes: 2, setup: magicDNSSetup, run: bodyRun(magicDNSTraffic)})
}

// magicDNSSetup gives control a MagicDNS domain and resolver.
func magicDNSSetup(r *scenarioRun) error {
	return r.t.magicDNSConfig()
}

func magicDNSProbeBody(variant string) func(scenarioRun) error {
	return func(r scenarioRun) error { return magicDNSProbe(r, r.nodes[0], variant) }
}

// A peer advertises both service addresses, so leaked packets have a real route.
func magicDNSTraffic(run scenarioRun) error {
	nodes := run.nodes
	var keys [2]key.NodePublic
	for i, n := range nodes {
		var err error
		keys[i], err = n.nodeKey(run.ctx)
		if err != nil {
			return err
		}
	}
	routes := []netip.Prefix{netip.MustParsePrefix("100.100.100.100/32"), netip.MustParsePrefix("fd7a:115c:a1e0::53/128")}
	for _, p := range []struct {
		n    *node
		body string
	}{
		{nodes[1], `{"AdvertiseRoutes":["100.100.100.100/32","fd7a:115c:a1e0::53/128"],"AdvertiseRoutesSet":true}`},
		{nodes[0], `{"RouteAll":true,"RouteAllSet":true}`},
	} {
		if _, err := p.n.patchPrefs(run.ctx, p.body); err != nil {
			return fmt.Errorf("Quad100 route preferences: %w", err)
		}
	}
	peer := run.t.control.Node(keys[1]).Clone()
	peer.AllowedIPs = append(peer.AllowedIPs, routes...)
	peer.PrimaryRoutes = routes
	if !run.t.control.AddRawMapResponse(keys[1], &tailcfg.MapResponse{Node: peer}) ||
		!run.t.control.AddRawMapResponse(keys[0], &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{peer}}) {
		return fmt.Errorf("inject Quad100 subnet routes")
	}
	waitCtx, cancel := context.WithTimeout(run.ctx, 10*time.Second)
	defer cancel()
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		body, err := nodes[0].localAPI(waitCtx, localAPIStatusPath)
		return strings.Contains(body, "100.100.100.100/32") && strings.Contains(body, "fd7a:115c:a1e0::53/128"), err
	}); err != nil {
		return err
	}
	// Capture on the peer's TUN, including protocols that have no listening socket.
	capture := sys.InNetns(run.ctx, nodes[1].netns(), "python3", "-u", "-c", magicDNSCapture)
	ready, reader, stop, err := startReady(capture)
	if err != nil {
		return fmt.Errorf("Quad100 capture startup: %q: %v", ready, err)
	}
	defer stop()
	if ready != "ready\n" {
		return fmt.Errorf("Quad100 capture startup: %q: %v", ready, err)
	}
	if err := magicDNSProbe(run, nodes[0], "traffic"); err != nil {
		return err
	}
	out, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	run.record("peer.received-Quad100", strings.TrimSpace(string(out)))
	return capture.Wait()
}

//go:embed scripts/magic_dns_capture.py
var magicDNSCapture string

// Probe sockets live in the node's namespace, just like applications using DNS.
func magicDNSProbe(r scenarioRun, n *node, variant string) error {
	out, err := runDNSProbe(r.ctx, n, "-c", magicDNSSocketProbe, variant)
	if err != nil {
		return fmt.Errorf("DNS %s probe: %w: %s", variant, err, out)
	}
	r.record(variant, strings.Split(strings.TrimSpace(string(out)), "\n"))
	return nil
}

//go:embed scripts/magic_dns_socket_probe.py
var magicDNSSocketProbe string

// dnsAnswer is what a test DNS authority answers every query with: an A record
// 192.0.2.<octet>, or the error code rcode when it is set.
type dnsAnswer struct {
	octet byte
	rcode dnsmessage.RCode
}

func answerA(octet byte) dnsAnswer { return dnsAnswer{octet: octet} }

var (
	answerRefused  = dnsAnswer{rcode: dnsmessage.RCodeRefused}
	answerServFail = dnsAnswer{rcode: dnsmessage.RCodeServerFailure}
)

func (t *topology) dnsAuthority(reply dnsAnswer) (string, error) {
	return t.dnsAuthorityAt(reply, "0")
}

func (t *topology) dnsAuthorityAt(reply dnsAnswer, port string) (string, error) {
	return t.serveDNS(port, func(msg *dnsmessage.Message, tcp bool) bool {
		name := msg.Questions[0].Name.String()
		if name == "retry.external.test." && !tcp {
			return false
		}
		if reply.rcode != dnsmessage.RCodeSuccess {
			msg.RCode = reply.rcode
		} else if name == "truncated.external.test." && !tcp {
			msg.Truncated = true
		} else {
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 30},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, reply.octet}},
			}}
		}
		if name == "large.external.test." && len(msg.Answers) != 0 {
			for range 128 {
				msg.Answers = append(msg.Answers, msg.Answers[0])
			}
		}
		return true
	})
}

func (t *topology) serveDNS(port string, respond func(*dnsmessage.Message, bool) bool) (string, error) {
	var udp net.PacketConn
	var tcp net.Listener
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		udp, err = net.ListenPacket("udp4", bridgeIP+":"+port)
		if err != nil {
			return "", err
		}
		tcp, err = net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			break
		}
		udp.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			return "", err
		}
	}
	if err != nil {
		return "", err
	}
	t.cleanup = append(t.cleanup, func() { udp.Close(); tcp.Close() })
	answer := func(q []byte, tcp bool) []byte {
		var msg dnsmessage.Message
		if msg.Unpack(q) != nil || len(msg.Questions) != 1 {
			return nil
		}
		msg.Response, msg.RecursionAvailable = true, true
		msg.Additionals = nil
		if !respond(&msg, tcp) {
			return nil
		}
		out, _ := msg.Pack()
		return out
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, src, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			if p := answer(b[:n], false); p != nil {
				udp.WriteTo(p, src)
			}
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				var h [2]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				b := make([]byte, int(h[0])<<8|int(h[1]))
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				b = answer(b, true)
				if b != nil {
					c.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
				}
			}()
		}
	}()
	return udp.LocalAddr().String(), nil
}

func (t *topology) magicDNSConfig() error {
	upstream, err := t.dnsAuthority(answerA(80))
	if err != nil {
		return err
	}
	split, err := t.dnsAuthority(answerA(81))
	if err != nil {
		return err
	}
	refused, err := t.dnsAuthority(answerRefused)
	if err != nil {
		return err
	}
	failed, err := t.dnsAuthority(answerServFail)
	if err != nil {
		return err
	}
	t.control.MagicDNSDomain = "tail.test"
	t.control.DNSConfig = &tailcfg.DNSConfig{
		Proxied: true, Domains: []string{"tail.test"}, Resolvers: []*dnstype.Resolver{{Addr: refused}, {Addr: upstream}},
		Routes: map[string][]*dnstype.Resolver{"split.test": {{Addr: split}}, "refused.test": {{Addr: refused}},
			"failed.test": {{Addr: failed}}, "unsupported.test": {{Addr: "https://unknown.invalid/dns-query"}}},
		ExtraRecords: []tailcfg.DNSRecord{{Name: "extra.tail.test", Type: "A", Value: "192.0.2.25"}},
	}
	t.control.ModifyFirstMapResponse = func(res *tailcfg.MapResponse, req *tailcfg.MapRequest) {
		caps := tailcfg.NodeCapMap{"magicdns-aaaa": []tailcfg.RawMessage{}}
		t.control.SetNodeCapMap(req.NodeKey, caps)
		res.Node.CapMap = caps
	}
	return nil
}

type magicDNSMode bool

const (
	magicDNSDisabled magicDNSMode = false
	magicDNSEnabled  magicDNSMode = true
)

func magicDNS(r scenarioRun, mode magicDNSMode) error {
	for _, n := range r.nodes {
		waitCtx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
		err := sys.WaitFor(waitCtx, func() (bool, error) {
			s, _, code, err := n.cli(waitCtx, "status", "--json")
			return code == 0 && strings.Contains(s, "node1.tail.test"), err
		})
		cancel()
		if err != nil {
			return err
		}
		for _, server := range []string{"100.100.100.100", "fd7a:115c:a1e0::53"} {
			for _, transport := range []string{"+notcp", "+tcp"} {
				for _, q := range [][2]string{{"node1.tail.test", "A"}, {"node1.tail.test", "AAAA"}, {"node1", "A"},
					{"2.0.64.100.in-addr.arpa", "PTR"}, {"extra.tail.test", "A"}, {"missing.tail.test", "A"}, {"external.test", "A"},
					{"answer.split.test", "A"}, {"answer.unsupported.test", "A"}, {"refused.test", "A"}, {"failed.test", "A"},
					{"retry.external.test", "A"}, {"truncated.external.test", "A"}} {
					lines, err := magicDNSQuery(r.ctx, n, server, transport, q)
					if err != nil {
						return err
					}
					r.record(fmt.Sprintf("node%d.%s.%s.%s.%s", n.index, server, transport, q[0], q[1]), lines)
				}
			}
		}
		if err := recordClientMetrics(r, n, fmt.Sprintf("node%d.dns-metrics", n.index), func(name string) bool {
			switch name {
			case "dns_resolve_local", "dns_resolve_local_error_refused", "dns_query_respond_error_not_fqdn",
				"dns_reverse_miss_bonjour", "dns_reverse_miss_other", "dns_query_fwd_drop_bonjour",
				"dns_query_fwd_error_no_upstream":
				return true
			}
			return false
		}); err != nil {
			return err
		}
	}
	// Preference updates must reconfigure DNS without waiting for a netmap.
	for _, accept := range []magicDNSMode{!mode, mode} {
		if _, err := r.nodes[0].patchPrefs(r.ctx, fmt.Sprintf(`{"CorpDNS":%t,"CorpDNSSet":true}`, accept)); err != nil {
			return fmt.Errorf("accept-dns patch: %w", err)
		}
		for _, q := range [][2]string{{"node1", "A"}, {"missing.tail.test", "A"}, {"external.test", "A"}} {
			lines, err := magicDNSQuery(r.ctx, r.nodes[0], "100.100.100.100", "+notcp", q)
			if err != nil {
				return err
			}
			r.record(fmt.Sprintf("accept-dns=%t.%s", accept, q[0]), lines)
		}
	}
	// A streamed DNSConfig change must replace the engine's local snapshot.
	r.t.control.AddDNSRecords(tailcfg.DNSRecord{Name: "updated.tail.test", Type: "A", Value: "192.0.2.26"})
	waitCtx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	var updated []string
	err := sys.WaitFor(waitCtx, func() (bool, error) {
		var err error
		updated, err = magicDNSQuery(waitCtx, r.nodes[0], "100.100.100.100", "+notcp", [2]string{"updated.tail.test", "A"})
		return strings.Contains(strings.Join(updated, " "), "192.0.2.26"), err
	})
	if err != nil {
		return err
	}
	r.record("netmap.updated-record", updated)
	if mode == magicDNSEnabled {
		return magicDNSBase(r, r.nodes[0])
	}
	return nil
}

// Keep DNS status, flags, records and TTLs; IDs and SOA wall-clock serials vary.
func magicDNSQuery(ctx context.Context, n *node, server, transport string, q [2]string) ([]string, error) {
	args := []string{"dig"}
	if server != "" {
		args = append(args, "@"+server)
	} else {
		args = append([]string{"nsenter", "-t", fmt.Sprint(n.cmd.Process.Pid), "-m"}, args...)
	}
	args = append(args, q[0], q[1], transport, "+time=3", "+tries=1", "+noedns", "+noall", "+comments", "+answer", "+authority")
	out, err := sys.InNetns(ctx, n.netns(), args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("DNS %s %s %s: %w: %s", server, transport, q[0], err, out)
	}
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, ";; ->>HEADER<<-") {
			start := strings.Index(line, "status:")
			end := strings.Index(line, ", id:")
			if start >= 0 && end > start {
				lines = append(lines, line[start:end])
			}
		}
		if strings.HasPrefix(line, ";; flags:") {
			lines = append(lines, strings.TrimSpace(line))
		}
		if line != "" && !strings.HasPrefix(line, ";") {
			f := strings.Fields(line)
			// SOA serial is the resolver's wall clock; TTLs remain observable.
			if len(f) == 11 && f[3] == "SOA" {
				f[6] = "<serial>"
			}
			lines = append(lines, strings.Join(f, " "))
		}
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty DNS result: %s", out)
	}
	return lines, nil
}
