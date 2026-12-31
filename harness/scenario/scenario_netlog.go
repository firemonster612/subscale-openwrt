// Compare the flow record delivered to the audit log collection after a ping burst.

package scenario

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

const (
	auditHost = "log.tailscale.com"
	auditVIP  = "100.100.10.20"
	auditMasq = "100.64.99.100"
	auditLAN  = "10.99.0.222"
)

var auditNodeID = strings.Repeat("01", 32)
var auditDomainID = strings.Repeat("02", 32)

func init() {
	register(
		scenarioDef{name: "netlog", nodes: 2, prepareNode: netlogNode, run: netlogScenario(false)},
		scenarioDef{name: "netlog-probes", nodes: 2, setup: magicDNSSetup, prepareNode: netlogNode, run: netlogScenario(true)},
	)
}

func netlogScenario(probes bool) preparedRun {
	return func(r *scenarioRun) (bodyRun, error) {
		sink, err := netlogSink(r)
		if err != nil {
			return nil, err
		}
		return withAddresses(func(r scenarioRun) error {
			return runNetlogScenario(r, sink, probes)
		}), nil
	}
}

func runNetlogScenario(r scenarioRun, sink *logSink, probes bool) error {
	n := r.nodes[0]
	omit, err := n.omits("netlog")
	if err != nil || omit {
		return err
	}
	if err := waitPeers(r.ctx, n, 20*time.Second, "the audit peer", func(s nodeStatus) bool {
		return s.BackendState == "Running" && len(s.Peer) == 1
	}); err != nil {
		return err
	}
	if probes {
		if err := netlogRouteSetup(r); err != nil {
			return err
		}
	} else if err := netlogDirectPeers(r); err != nil {
		return err
	}
	if err := pingUntilDirect(r.ctx, n, r.addresses[1]); err != nil {
		return err
	}
	if !probes {
		if err := pingUntilDirect(r.ctx, r.nodes[1], r.addresses[0]); err != nil {
			return err
		}
	}
	// Complete the WireGuard handshake before enabling auditing so it cannot
	// race with the UDP path change or change the measured packet count.
	if err := netlogPing(r, "1"); err != nil {
		return err
	}
	if err := enableNetlog(r, probes); err != nil {
		return err
	}
	if probes {
		return netlogProbes(r, sink)
	}
	if err := netlogPing(r, "2"); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	uploads := sink.since(wait, 0, 15*time.Second)
	if len(uploads) != 1 || !uploads[0].Valid || len(uploads[0].audit) != 1 {
		return fail("expected one audit record, got %v", uploads)
	}
	u := uploads[0]
	want := "/c/tailtraffic.log.tailscale.io/" + auditNodeID
	if u.Method != "POST" || u.Path != want || u.copyID != auditDomainID {
		return fail("wrong audit upload target: %s %s", u.Method, u.Path)
	}
	raw := u.audit[0]
	if err := checkNetlogWindow(raw, u.received); err != nil {
		return err
	}
	r.record("netlog.record", normalizeNetlog(raw))
	return nil
}

// Keep DERP available for login, then remove each peer's fallback before measuring direct traffic.
func netlogDirectPeers(r scenarioRun) error {
	var keys [2]key.NodePublic
	for i, n := range r.nodes {
		var err error
		keys[i], err = n.nodeKey(r.ctx)
		if err != nil {
			return err
		}
	}
	for i, n := range r.nodes {
		peerKey := keys[1-i]
		peer := r.t.control.Node(peerKey).Clone()
		peer.HomeDERP = 0
		// In v1.104.7 a zero DERP region in a peer patch leaves the old region intact.
		if !r.t.control.AddRawMapResponse(keys[i], &tailcfg.MapResponse{Peers: []*tailcfg.Node{peer}}) {
			return fail("remove node%d audit peer's DERP fallback", i)
		}
		if err := waitPeers(r.ctx, n, 8*time.Second, "audit peer without a DERP fallback", func(s nodeStatus) bool {
			p := s.Peer[peerKey.String()]
			return p != nil && p.Relay == ""
		}); err != nil {
			return err
		}
	}
	return nil
}

func netlogRouteSetup(r scenarioRun) error {
	a, b := r.nodes[0], r.nodes[1]
	ak, err := a.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	bk, err := b.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	r.t.control.SetMasqueradeAddresses([]testcontrol.MasqueradePair{{
		Node: ak, Peer: bk, NodeMasqueradesAs: netip.MustParseAddr(auditMasq),
	}})
	r.t.control.SetNodeCapMap(ak, vipServiceCaps)
	r.t.control.SetSubnetRoutes(ak, []netip.Prefix{netip.MustParsePrefix(auditVIP + "/32")})
	if err := awaitVIPApproval(r.ctx, a); err != nil {
		return err
	}
	s := newServeClient(r, a)
	defer s.client.transport.CloseIdleConnections()
	const config = `{"Services":{"svc:db":{"TCP":{"4202":{"HTTP":true}},"Web":{"db.tail.test:4202":{"Handlers":{"/":{"Text":"audit"}}}}}}}`
	if code, body, _, err := s.request(r.ctx, "POST", config, ""); err != nil || code != 200 {
		return fail("set the audit VIP config: %d %s: %v", code, body, err)
	}
	if _, stderr, code, err := a.cli(r.ctx, "serve", "advertise", "svc:db"); err != nil || code != 0 {
		return fail("advertise the audit VIP: %s: %v", stderr, err)
	}
	if _, stderr, code, err := b.cli(r.ctx, "set", "--advertise-exit-node"); err != nil || code != 0 {
		return fail("offer the audit exit node: %s: %v", stderr, err)
	}
	if err := approveExitNode(r.ctx, r.t, a, b); err != nil {
		return err
	}
	if _, stderr, code, err := a.cli(r.ctx, "set", "--exit-node="+r.addresses[1]); err != nil || code != 0 {
		return fail("select the audit exit node: %s: %v", stderr, err)
	}
	wait, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	return sys.WaitFor(wait, func() (bool, error) {
		routes, err := table52(wait, a)
		return strings.Contains(routes, "10.99.0.0/24 dev"), err
	})
}

type auditFlow struct {
	Src, Dst       netip.AddrPort
	Proto          uint8
	TxPkts, RxPkts uint64
}

func netlogProbes(r scenarioRun, sink *logSink) error {
	a := r.nodes[0]
	if stdout, stderr, code, err := a.cli(r.ctx, "ping", "--tsmp", "-c", "1", r.addresses[1]); err != nil || code != 0 {
		return fail("audit TSMP ping: %s %s: %v", stdout, stderr, err)
	}
	if out, err := sys.InNetns(r.ctx, a.netns(), "curl", "--noproxy", "*", "-fsS", "--max-time", "2",
		"-H", "Host: db.tail.test", "http://"+auditVIP+":4202/").CombinedOutput(); err != nil || string(out) != "audit" {
		return fail("audit local VIP response: %s: %v", out, err)
	}
	if err := sys.InNetnsThread(a.netns(), func() error {
		dst := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(auditLAN + ":12345"))
		conn, err := net.DialUDP("udp4", nil, dst)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = conn.Write([]byte("audit"))
		return err
	}); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	var offset int
	var pong, masquerade, vip, lan bool
	for wait.Err() == nil {
		uploads := sink.since(wait, offset, 15*time.Second)
		offset += len(uploads)
		for _, upload := range uploads {
			for _, raw := range upload.audit {
				var entry struct {
					Virtual []auditFlow `json:"virtualTraffic"`
					Subnet  []auditFlow `json:"subnetTraffic"`
					Exit    []auditFlow `json:"exitTraffic"`
				}
				if err := json.Unmarshal(raw, &entry); err != nil {
					return err
				}
				for _, f := range entry.Virtual {
					pong = pong || f.Proto == 99 && f.RxPkts == 1 &&
						f.Src.Addr().String() == r.addresses[0] && f.Dst.Addr().String() == r.addresses[1]
				}
				for _, f := range append(entry.Virtual, entry.Exit...) {
					masquerade = masquerade || f.Proto == 99 && f.TxPkts == 1 &&
						f.Src.Addr().String() == auditMasq && f.Dst.Addr().String() == r.addresses[1]
				}
				for _, f := range entry.Subnet {
					vip = vip || f.Proto == 6 && f.RxPkts > 0 &&
						f.Dst == netip.MustParseAddrPort(auditVIP+":4202")
					lan = lan || f.Proto == 17 && f.TxPkts == 1 &&
						f.Dst == netip.MustParseAddrPort(auditLAN+":12345")
				}
			}
		}
		if pong && masquerade && vip && lan {
			r.record("netlog.probes", "TSMP pong received, SNAT recorded, VIP reply injected, exit LAN classified as subnet")
			return nil
		}
	}
	return fail("missing audit probes: pong=%t masquerade=%t VIP=%t LAN=%t", pong, masquerade, vip, lan)
}

func netlogPing(r scenarioRun, count string) error {
	n := r.nodes[0]
	if out, err := sys.InNetns(r.ctx, n.netns(), "ping", "-c", count, "-i", "0.1", "-W", "2",
		r.addresses[1]).CombinedOutput(); err != nil {
		return fail("kernel ping: %v: %s", err, out)
	}
	return nil
}

func enableNetlog(r scenarioRun, probes bool) error {
	n := r.nodes[0]
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	self := r.t.control.Node(key).Clone()
	self.DataPlaneAuditLogID = auditNodeID
	self.CapMap = tailcfg.NodeCapMap{nodecap.DataPlaneAuditLogs: nil}
	if probes {
		self.CapMap[nodecap.LogExitFlows] = nil
		self.CapMap[vipHostCapability] = vipServiceCaps[vipHostCapability]
	}
	if !r.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{
		Node: self, DomainDataPlaneAuditLogID: auditDomainID,
	}) {
		return fail("inject audit log IDs")
	}
	wait, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	log := filepath.Join(r.out, "node0.log")
	return sys.WaitFor(wait, func() (bool, error) {
		lines, err := os.ReadFile(log)
		return strings.Contains(string(lines), "starting up network logger"), err
	})
}

func netlogSink(r *scenarioRun) (*logSink, error) {
	hosts := filepath.Join(r.out, "audit-hosts")
	if err := os.WriteFile(hosts, []byte(bridgeIP+" "+auditHost+"\n"), 0o644); err != nil {
		return nil, err
	}
	roots := filepath.Join(r.out, "audit-root.pem")
	cert, err := controlListenerCert(roots, auditHost)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(bridgeIP, "443"))
	if err != nil {
		return nil, err
	}
	sink := &logSink{}
	server := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if strings.HasPrefix(req.URL.Path, "/c/tailtraffic.log.tailscale.io/") {
				sink.ServeHTTP(w, req)
			}
		})}
	go server.ServeTLS(ln, "", "")
	r.t.cleanup = append(r.t.cleanup, func() { server.Close() })
	return sink, nil
}

func netlogNode(r *scenarioRun, n *node) error {
	if n.index != 0 {
		return nil
	}
	n.launcher = []string{"unshare", "--mount", "sh", "-ec",
		`mount --bind "$1" /etc/hosts; shift; exec "$@"`, "sh", filepath.Join(r.out, "audit-hosts")}
	n.env = append(n.env, "TS_NO_LOGS_NO_SUPPORT=false", "SSL_CERT_FILE="+filepath.Join(r.out, "audit-root.pem"),
		"NO_PROXY="+auditHost, "TS_DEBUG_FORCE_H1_LOGS=true")
	return nil
}

func checkNetlogWindow(raw json.RawMessage, received time.Time) error {
	var entry struct {
		Start, End time.Time
		Logtail    struct {
			Time time.Time `json:"client_time"`
			ID   uint64    `json:"proc_id"`
			Seq  uint64    `json:"proc_seq"`
		}
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		return err
	}
	if span := entry.End.Sub(entry.Start); span < 4950*time.Millisecond || span > 7*time.Second {
		return fail("audit window %s", span)
	}
	if entry.Logtail.Time.Before(entry.End) || entry.Logtail.ID == 0 || entry.Logtail.Seq != 1 {
		return fail("missing audit record metadata")
	}
	if delay := received.Sub(entry.Logtail.Time); delay < 1950*time.Millisecond || delay > 5*time.Second {
		return fail("audit upload delay %s", delay)
	}
	return nil
}

var auditTimes = regexp.MustCompile(`"(client_time|start|end)":"[^"]+"`)
var auditProcess = regexp.MustCompile(`"proc_id":[0-9]+`)

var auditEndpoint = regexp.MustCompile(`("dst":")(10\.99\.[0-9]+\.[0-9]+):[0-9]+(")`)

func normalizeNetlog(raw json.RawMessage) string {
	out := auditTimes.ReplaceAllString(string(raw), `"${1}":"<time>"`)
	out = auditProcess.ReplaceAllString(out, `"proc_id":"<process>"`)
	return auditEndpoint.ReplaceAllString(out, `${1}${2}:<port>${3}`)
}
