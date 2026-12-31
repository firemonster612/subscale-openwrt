// Peer relay: node0 runs the relay server, and node1 and node2, clients that cannot reach
// each other directly (a blackhole route between their namespaces), must meet through
// it. Control grants the relay capabilities with PeerRelayGrants. The scenario records
// node0's `debug peer-relay-sessions` and its LocalAPI JSON, node0's Hostinfo.PeerRelay at
// control, and each client's ping path and status of the other while the server is on,
// off, on again and moved to another port; then the block lifts and the clients move
// to a direct path. Kernel pings and a TCP echo cross whatever path is up. Last, node0
// switches to a second profile, another node with the same port, whose server must
// start with no sessions. A build without relayserver keeps the pref but never answers
// allocations, so its clients stay on DERP. Bulk throughput through the relay and then
// direct goes to relay-bulk.txt, outside the transcript.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "peer-relay", nodes: 3, setup: peerRelaySetup, blocked: [][2]int{{1, 2}},
		matrix: matrixSubsets, cross: crossNode0, run: bodyRun(peerRelay)})
}

func peerRelaySetup(r *scenarioRun) error {
	r.t.control.PeerRelayGrants = true
	r.t.control.AllNodesSameUser = false // node0's second login is a second profile
	return nil
}

const (
	relayPort      = "40000"
	relayMovedPort = "40001"
	// Clients rediscover relay paths every 30 s; allow two rounds and the binds.
	relayWait = 100 * time.Second
	// Bulk echo through each path: flows of relayBulkBytes each way.
	relayBulkFlows, relayBulkBytes = 4, 10 << 20
)

var (
	relayDisco    = regexp.MustCompile(`d:[0-9a-f]{16}`)
	relayCounters = regexp.MustCompile(`Packets: \d+ Bytes: \d+`)
	relayVNI      = regexp.MustCompile(`:vni:\d+`)
	relayCount    = regexp.MustCompile(`"(PacketsTx|BytesTx)":\d+`)
	relayEndpoint = regexp.MustCompile(`"Endpoint":"[^"]+"`)
)

type peerRelayRun struct {
	scenarioRun
	omitted bool
	ips     [3]string // each node's Tailscale IPv4
	bulk    strings.Builder
}

func peerRelay(r scenarioRun) error {
	p := peerRelayRun{scenarioRun: r}
	var err error
	if p.omitted, err = r.nodes[0].omits("relayserver"); err != nil {
		return err
	}
	for i := 1; i < 3; i++ {
		ip, err := r.nodes[i].ipv4(r.ctx)
		if err != nil {
			return fail("node%d discovering IPv4: %v", i, err)
		}
		p.ips[i] = ip
	}
	if err := p.secondProfile(); err != nil {
		return err
	}
	if err := p.setPort(relayPort); err != nil {
		return err
	}
	if err := p.sessions("on"); err != nil {
		return err
	}
	if err := p.access(); err != nil {
		return err
	}
	if err := p.hostinfo("on", relayAdvertisement(!p.omitted)); err != nil {
		return err
	}
	firstWait := relayWait
	if p.omitted {
		firstWait = 35 * time.Second // one discovery round shows nobody answers
	}
	if err := p.paths("on", "peer-relay", firstWait); err != nil {
		return err
	}
	if err := p.traffic("on", relayTrafficMode(!p.omitted)); err != nil {
		return err
	}
	if err := recordRelayMetrics(r, p.nodes[0], "forwarded", true); err != nil {
		return err
	}
	if err := p.setPort(""); err != nil {
		return err
	}
	if err := p.sessions("off"); err != nil {
		return err
	}
	if err := p.hostinfo("off", relayUnadvertised); err != nil {
		return err
	}
	if err := p.paths("off", "DERP", 30*time.Second); err != nil {
		return err
	}
	for _, step := range []struct{ name, port string }{{"on-again", relayPort}, {"moved", relayMovedPort}} {
		if err := p.setPort(step.port); err != nil {
			return err
		}
		wait := relayWait
		if p.omitted {
			wait = 5 * time.Second
		}
		if err := p.paths(step.name, "peer-relay(10.99.0.10:"+step.port, wait); err != nil {
			return err
		}
		if err := p.traffic(step.name, relayPingAndEcho); err != nil {
			return err
		}
	}
	if err := p.direct(); err != nil {
		return err
	}
	if err := p.cli("switch", "beta"); err != nil {
		return err
	}
	return p.sessions("switched")
}

// direct lifts the block between the clients while the relay path is in use; both
// must move to the other's direct address, which betterAddr prefers to any relay.
func (p *peerRelayRun) direct() error {
	if err := changeDirectPath(p.ctx, "del", 1, 2); err != nil {
		return err
	}
	if err := p.paths("direct", "10.99.0.", relayWait); err != nil {
		return err
	}
	if err := p.traffic("direct", relayWithBulk); err != nil {
		return err
	}
	fmt.Print(p.bulk.String())
	return os.WriteFile(filepath.Join(filepath.Dir(p.nodes[0].dir), "relay-bulk.txt"), []byte(p.bulk.String()), 0o644)
}

// secondProfile logs node0 in as a second node, profile beta with the moved port, and
// switches back to its first profile, alpha.
func (p *peerRelayRun) secondProfile() error {
	for _, args := range [][]string{{"set", "--nickname=alpha"},
		loginArgs([]string{"login"}, p.t.url, loginOptions{
			hostname: "node0b", netfilter: "off", afterHostname: []string{"--nickname=beta"},
		}),
		{"set", "--relay-server-port=" + relayMovedPort}, {"switch", "alpha"}} {
		if err := p.cli(args...); err != nil {
			return err
		}
	}
	return nil
}

func (p *peerRelayRun) cli(args ...string) error {
	_, stderr, code, err := p.nodes[0].cli(p.ctx, args...)
	if err == nil && code != 0 {
		err = fail("node0 %v exited %d: %s", args, code, stderr)
	}
	return err
}

func (p *peerRelayRun) setPort(port string) error {
	_, code, err := p.observe(p.nodes[0], "set", "--relay-server-port="+port)
	if err == nil && code != 0 {
		err = fail("node0 set --relay-server-port=%s exited %d", port, code)
	}
	return err
}

// sessions records `debug peer-relay-sessions` with disco keys, counters and client ports
// normalized and each session's two directions sorted, then the LocalAPI reply.
func (p *peerRelayRun) sessions(step string) error {
	stdout, stderr, code, err := p.nodes[0].cli(p.ctx, "debug", "peer-relay-sessions")
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	for i, line := range lines {
		lines[i] = relayCounters.ReplaceAllString(relayDisco.ReplaceAllString(line, "d:<disco>"), "Packets: N Bytes: N")
	}
	for i := range lines {
		if strings.HasPrefix(lines[i], "VNI: ") && i+2 < len(lines) {
			sort.Strings(lines[i+1 : i+3])
		}
	}
	p.record("node0.peer-relay-sessions."+step, cliStreams{Exit: code, Stdout: strings.Join(lines, "\n"), Stderr: strings.TrimSpace(stderr)})
	return p.sessionsJSON(step)
}

// sessionsJSON records the LocalAPI reply: status, content type and the body with disco
// keys, counters and endpoints normalized, plus each session's sorted client addresses.
func (p *peerRelayRun) sessionsJSON(step string) error {
	client := p.nodes[0].localAPIClient()
	defer client.transport.CloseIdleConnections()
	res, err := client.stream(p.ctx, "GET", "/localapi/v0/debug-peer-relay-sessions", nil, nil, 3*time.Second)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	var st struct {
		Sessions []struct {
			VNI              uint32
			Client1, Client2 struct{ Endpoint string }
		}
	}
	clients := []string{}
	if res.StatusCode == 200 && json.Unmarshal(body, &st) == nil {
		for _, s := range st.Sessions {
			ends := []string{s.Client1.Endpoint, s.Client2.Endpoint}
			for i, e := range ends {
				if host, _, err := net.SplitHostPort(e); err == nil {
					ends[i] = host
				}
			}
			sort.Strings(ends)
			clients = append(clients, fmt.Sprintf("vni %d: %s", s.VNI, strings.Join(ends, " ")))
		}
	}
	text := relayEndpoint.ReplaceAllString(relayCount.ReplaceAllString(relayDisco.ReplaceAllString(string(body), "d:<disco>"),
		`"$1":N`), `"Endpoint":"<client>"`)
	p.record(
		"node0.peer-relay-sessions-json."+step,
		map[string]any{"status": res.StatusCode, "type": res.Header.Get("Content-Type"), "body": text, "clients": clients},
	)
	return nil
}

// access records the route's answers to other methods and to an unprivileged reader.
func (p *peerRelayRun) access() error {
	const path = "/localapi/v0/debug-peer-relay-sessions"
	for _, method := range []string{"POST", "HEAD"} {
		code, body, err := p.nodes[0].localAPIRequest(p.ctx, method, path, "")
		if err != nil {
			return err
		}
		p.record("node0.peer-relay-sessions-method", localAPIStatus{Method: method, Status: code, Body: body})
	}
	stdout, stderr, exit, err := p.nodes[0].cliAs(p.ctx, 65534, "debug", "localapi", "GET", path)
	if err != nil {
		return err
	}
	p.record("node0.peer-relay-sessions-unprivileged", cliStreams{Exit: exit, Stdout: strings.TrimSpace(stdout), Stderr: strings.TrimSpace(stderr)})
	return nil
}

type relayAdvertisement bool

const relayUnadvertised relayAdvertisement = false

// hostinfo waits for node0's Hostinfo.PeerRelay to reach want at control and records it.
func (p *peerRelayRun) hostinfo(step string, want relayAdvertisement) error {
	got := false
	wait, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	_ = sys.WaitFor(wait, func() (bool, error) {
		if n, ok := p.t.controlNode(p.nodes[0]); ok {
			got = n.Hostinfo.AsStruct().PeerRelay
		}
		return got == bool(want), nil
	})
	p.record("control.node0.PeerRelay."+step, got)
	return nil
}

// paths has each client ping the other until the reply's path starts with want or
// wait passes, then records that path without its VNI, and its status of the other.
func (p *peerRelayRun) paths(step, want string, wait time.Duration) error {
	for _, c := range [][2]int{{1, 2}, {2, 1}} {
		if err := p.path(c[0], c[1], step, want, wait); err != nil {
			return err
		}
	}
	return nil
}

func (p *peerRelayRun) path(from, to int, step, want string, wait time.Duration) error {
	last := "none"
	waitCtx, cancel := context.WithTimeout(p.ctx, wait)
	defer cancel()
	err := sys.WaitForDelay(waitCtx, func() (bool, error) {
		stdout, _, _, err := p.nodes[from].cli(p.ctx, "ping", "-c", "1", "--until-direct=false", "--timeout=3s", p.ips[to])
		if err != nil {
			return false, fmt.Errorf("node%d path ping: %w", from, err)
		}
		if at := strings.Index(stdout, " via "); at >= 0 {
			via := stdout[at+5:]
			if end := strings.Index(via, " in "); end >= 0 {
				via = via[:end]
			}
			last = relayVNI.ReplaceAllString(via, "")
			if strings.HasPrefix(last, "DERP(") {
				last = "DERP"
			}
		}
		return strings.HasPrefix(last, want), nil
	}, time.Second)
	if err != nil && (err != context.DeadlineExceeded || p.ctx.Err() != nil) {
		return err
	}
	port := ""
	if host, rest, ok := strings.Cut(strings.TrimPrefix(last, "peer-relay("), ")"); ok && rest == "" {
		_, port, _ = net.SplitHostPort(host)
	}
	// The normalizer hides ip:port ports; the relay's configured port stays visible.
	p.record(fmt.Sprintf("node%d.ping-path.%s", from, step), map[string]string{"path": last, "relay-port": port})
	stdout, _, code, err := p.nodes[from].cli(p.ctx, "status", "--json")
	if err != nil || code != 0 {
		return fail("node%d status: exit %d, %v", from, code, err)
	}
	st, err := decodeStatus(stdout)
	if err != nil {
		return fail("node%d status JSON: %v", from, err)
	}
	for _, peer := range st.Peer {
		if peer.HostName == p.nodes[to].hostname() {
			p.record(fmt.Sprintf("node%d.status-node%d.%s", from, to, step),
				map[string]string{"CurAddr": peer.CurAddr, "PeerRelay": relayVNI.ReplaceAllString(peer.PeerRelay, "")})
		}
	}
	return nil
}

type relayTrafficMode bool

const (
	relayPingAndEcho relayTrafficMode = false
	relayWithBulk    relayTrafficMode = true
)

// traffic runs kernel pings and a TCP echo from node1 to node2 through whatever path is
// up, then records sessions. With bulk it also times a bulk echo for relay-bulk.txt.
func (p *peerRelayRun) traffic(step string, mode relayTrafficMode) error {
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	err := sys.InNetns(ctx, p.nodes[1].netns(), "ping", "-c", "3", "-W", "2", p.ips[2]).Run()
	cancel()
	p.record("node1.kernel-ping."+step, outcome(err))
	address, cleanup, err := tcpForwardListen(p.ctx, p.nodes[2].netns(), p.ips[2], "-", "echo")
	if err != nil {
		return err
	}
	defer cleanup()
	p.record(
		"node1.tcp-echo."+step,
		outcome(tcpForwardProbe(p.ctx, p.nodes[1], tcpProbe{target: address, identity: "-", mode: strconv.Itoa(1 << 20), count: 1})),
	)
	if mode == relayWithBulk {
		start := time.Now()
		err := tcpForwardProbe(p.ctx, p.nodes[1], tcpProbe{target: address, identity: "-", mode: strconv.Itoa(relayBulkBytes), count: relayBulkFlows})
		elapsed := time.Since(start).Seconds()
		fmt.Fprintf(&p.bulk, "%s: %d x %d MiB echo in %.2f s, %.2f MB/s each way (%s)\n", step,
			relayBulkFlows, relayBulkBytes>>20, elapsed, float64(relayBulkFlows*relayBulkBytes)/elapsed/1e6, outcome(err))
	}
	return p.sessions("traffic-" + step)
}

func outcome(err error) string {
	if err != nil {
		return "failure"
	}
	return "success"
}
