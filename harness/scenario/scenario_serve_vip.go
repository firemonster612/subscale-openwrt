// Compare service configuration, approval and the coordination server's view.

package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func init() {
	register(scenarioDef{name: "serve-vip", nodes: 2, setup: magicDNSSetup, run: bodyRun(serveVIP)},
		scenarioDef{name: "serve-vip-traffic", nodes: 2, setup: vipTrafficSetup, run: bodyRun(serveVIPTraffic)},
		scenarioDef{name: "us-serve-vip-traffic", nodes: 2, userspace: []int{1}, setup: vipTrafficSetup, run: bodyRun(serveVIPTraffic)})
}

const vipHostCapability = "service-host"

var vipServiceCaps = tailcfg.NodeCapMap{
	vipHostCapability: {tailcfg.RawMessage(`{"svc:db":["100.100.10.20","fd7a:115c:a1e0::1020"]}`)},
}

var vipAddrs = []string{"100.100.10.20", "fd7a:115c:a1e0::1020"}

func vipSetup(r *scenarioRun) error {
	if err := magicDNSSetup(r); err != nil {
		return err
	}
	assignVIPs(r, vipServiceCaps[vipHostCapability][0])
	return nil
}

func vipTrafficSetup(r *scenarioRun) error {
	if err := magicDNSSetup(r); err != nil {
		return err
	}
	// Put 96 inactive dual-stack assignments before the configured service.
	var assignments tailcfg.ServiceIPMappings
	if err := json.Unmarshal([]byte(vipServiceCaps[vipHostCapability][0]), &assignments); err != nil {
		return err
	}
	for i := 1; i <= 96; i++ {
		assignments[tailcfg.ServiceName(fmt.Sprintf("svc:approved-%03d", i))] = []netip.Addr{
			netip.AddrFrom4([4]byte{100, 100, 11, byte(i)}),
			netip.MustParseAddr(fmt.Sprintf("fd7a:115c:a1e0::11%02x", i)),
		}
	}
	capJSON, err := json.Marshal(assignments)
	if err != nil {
		return err
	}
	assignVIPs(r, tailcfg.RawMessage(capJSON))
	return nil
}

func assignVIPs(r *scenarioRun, assignments tailcfg.RawMessage) {
	r.t.control.ModifyFirstMapResponse = func(res *tailcfg.MapResponse, req *tailcfg.MapRequest) {
		if res.Node.Hostinfo.Hostname() != "node1" || res.Node.CapMap[vipHostCapability] != nil {
			return
		}
		if res.Node.CapMap == nil {
			res.Node.CapMap = make(tailcfg.NodeCapMap)
		}
		res.Node.CapMap[vipHostCapability] = []tailcfg.RawMessage{assignments}
		r.t.control.SetNodeCapMap(req.NodeKey, res.Node.CapMap)
	}
}

func serveVIP(r scenarioRun) error {
	n := r.nodes[1]
	k, err := r.t.registeredNodeKey(n)
	if err != nil {
		return err
	}
	s := newServeClient(r, n)
	defer s.client.transport.CloseIdleConnections()
	if err := serveVIPControl(r, n, k, "empty"); err != nil {
		return err
	}
	emptyName := `{"Services":{"":{"Tun":true},"svc:tun":{"Tun":true}}}`
	if status, body, _, err := s.request(r.ctx, "POST", emptyName, ""); err != nil || status != 200 {
		return fail("setting empty-name VIP config: %d %s %v", status, body, err)
	}
	if err := serveVIPControl(r, n, k, "empty-name"); err != nil {
		return err
	}
	// One service with consecutive TCP ports, a UNIX forward, one TUN
	// service and one advertised service without local handlers.
	config := `{"Services":{"svc:db":{"TCP":{"42":{"TCPForward":"unix:/run/db.sock"},"43":{"TCPForward":"127.0.0.1:22"},"10001":{"TCPForward":"127.0.0.1:22","TerminateTLS":"db.tail.test"}}},"svc:tun":{"Tun":true}}}`
	if status, body, _, err := s.request(r.ctx, "POST", config, ""); err != nil || status != 200 {
		return fail("setting VIP config: %d %s %v", status, body, err)
	}
	if err := recordCLI(r, n, "serve", "status"); err != nil {
		return err
	}
	for _, step := range []struct {
		name string
		args []string
	}{
		{"configured", nil},
		{"advertise-db", []string{"advertise", "svc:db"}},
		{"advertise-without-config", []string{"advertise", "svc:remote"}},
		{"drain-db", []string{"drain", "svc:db"}},
		{"clear-db", []string{"clear", "svc:db"}},
		{"reset", []string{"reset"}},
	} {
		if step.args != nil {
			if err := serveCLICommand(r.ctx, s, append([]string{"serve"}, step.args...)); err != nil {
				return err
			}
		}
		if err := serveVIPControl(r, n, k, step.name); err != nil {
			return err
		}
	}
	if err := serveVIPApproval(r, s, k); err != nil {
		return err
	}
	return serveVIPWideConfig(r, s, k)
}

func serveVIPWideConfig(r scenarioRun, s *serveClient, k key.NodePublic) error {
	ports := make([]string, 16)
	for i := range ports {
		ports[i] = fmt.Sprintf(`"%d":{}`, 10000+2*i)
	}
	services := make([]string, 8)
	for i := range services {
		services[i] = fmt.Sprintf(`"%d%s":{"TCP":{%s}}`, i, strings.Repeat("x", 249), strings.Join(ports, ","))
	}
	config := `{"Services":{` + strings.Join(services, ",") + `}}`
	if status, body, _, err := s.request(r.ctx, "POST", config, ""); err != nil || status != 200 {
		return fail("setting wide VIP config: %d %s %v", status, body, err)
	}
	const names = "!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	patch := `{"AdvertiseServicesSet":true,"AdvertiseServices":["` + strings.Join(strings.Split(names, ""), `","`) + `"]}`
	if _, err := s.node.patchPrefs(r.ctx, patch); err != nil {
		return err
	}
	return serveVIPControl(r, s.node, k, "wide-config")
}

func serveVIPControl(r scenarioRun, n *node, k key.NodePublic, stage string) error {
	out, err := c2nSend(r.ctx, r.t, k, c2nCase{method: "GET", target: "/vip-services"})
	if err != nil {
		return err
	}
	r.record("vip.c2n."+stage, out)
	if out["status"] != 200 {
		return fail("vip-services %s: %v", stage, out)
	}
	var result tailcfg.C2NVIPServicesResponse
	if err := json.Unmarshal([]byte(out["body"].(string)), &result); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		p, ok := r.t.controlNode(n)
		return ok && p.Hostinfo.ServicesHash() == result.ServicesHash, nil
	}); err != nil {
		return fmt.Errorf("waiting for Hostinfo ServicesHash %q after %s: %w", result.ServicesHash, stage, err)
	}
	r.record("vip.hostinfo."+stage, result.ServicesHash)
	return nil
}

func serveVIPApproval(r scenarioRun, s *serveClient, k key.NodePublic) error {
	n := s.node
	p := r.t.control.Node(k)
	p.Tags = []string{"tag:service"}
	r.t.control.UpdateNode(p)
	r.t.control.SetNodeCapMap(k, vipServiceCaps)
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		st, err := n.statusWithoutPeers(ctx)
		if err != nil || st.Self == nil {
			return false, err
		}
		value, approved := st.Self.CapMap[vipHostCapability]
		if approved {
			r.record("vip.approval", value)
		}
		return approved, nil
	}); err != nil {
		return fmt.Errorf("service approval and tag: %w", err)
	}
	if err := serveCLICommand(ctx, s, []string{"serve", "--service=svc:db", "--tcp=4200", "4201"}); err != nil {
		return err
	}
	return serveVIPControl(r, n, k, "approved")
}

func routeToVIPs(r scenarioRun) error {
	a, b := r.nodes[0], r.nodes[1]
	k, err := r.t.registeredNodeKey(b)
	if err != nil {
		return err
	}
	if _, err := a.patchPrefs(r.ctx, `{"RouteAllSet":true,"RouteAll":true}`); err != nil {
		return err
	}
	var routes []netip.Prefix
	for _, addr := range vipAddrs {
		ip := netip.MustParseAddr(addr)
		routes = append(routes, netip.PrefixFrom(ip, ip.BitLen()))
	}
	r.t.control.SetSubnetRoutes(k, routes)
	return awaitVIPApproval(r.ctx, b)
}

func serveVIPTraffic(r scenarioRun) error {
	a, b := r.nodes[0], r.nodes[1]
	if err := routeToVIPs(r); err != nil {
		return err
	}
	unix := filepath.Join(b.dir, "vip-echo.sock")
	server := sys.InNetns(r.ctx, b.netns(), "python3", "-u", "-c", serveEchoServer, unix, b.socket())
	port, _, stop, err := startReady(server)
	if err != nil {
		return err
	}
	defer stop()
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	const configTemplate = `{
		"TCP":{"4202":{"HTTP":true}},
		"Web":{"node1.tail.test:4202":{"Handlers":{"/":{"Text":"node"}}}},
		"Services":{"svc:db":{
			"TCP":{%s"4202":{"HTTP":true}},
			"Web":{"db.tail.test:4202":{"Handlers":{"/":{"Text":"service"}}}}
		}}
	}`
	echo := fmt.Sprintf(`"4200":{"TCPForward":"127.0.0.1:%s"},`, strings.TrimSpace(port))
	config := fmt.Sprintf(configTemplate, echo)
	if code, body, _, err := s.request(r.ctx, "POST", config, ""); err != nil || code != 200 {
		return fail("setting VIP config: %d %s %v", code, body, err)
	}
	for _, args := range [][]string{{"serve", "advertise", "svc:db"}, {"serve", "status"}} {
		if err := recordCLI(r, b, args...); err != nil {
			return err
		}
	}
	for _, addr := range vipAddrs {
		if err := probeVIP(r, a, "peer", addr, strings.TrimSpace(port), b.userspace); err != nil {
			return err
		}
		if !b.userspace {
			if err := probeVIP(r, b, "local", addr, strings.TrimSpace(port), false); err != nil {
				return err
			}
		}
	}
	if !b.userspace {
		out, err := sys.InNetns(r.ctx, b.netns(), "ip", "route", "show", "table", "52", "exact", "100.100.11.9/32").CombinedOutput()
		if err != nil || len(out) == 0 {
			return fail("missing inactive VIP route beyond the first eight services: %s %v", out, err)
		}
		r.record("vip.inactive-route", "installed")
	}
	metrics, err := b.localAPI(r.ctx, "/localapi/v0/usermetrics")
	if err != nil {
		return err
	}
	for _, direction := range []string{"inbound", "outbound"} {
		prefix := "tailscaled_serve_" + direction + `_bytes_total{service="svc:db"} `
		if !strings.Contains(metrics, "\n"+prefix) || strings.Contains(metrics, "\n"+prefix+"0\n") {
			return fail("missing nonzero service %s counter", direction)
		}
	}
	r.record("vip.metrics", "nonzero inbound and outbound counters for svc:db")
	if err := probeVIPRetiredPort(r, a, s, fmt.Sprintf(configTemplate, "")); err != nil {
		return err
	}
	return recordCLI(r, b, "serve", "drain", "svc:db")
}

func probeVIPRetiredPort(r scenarioRun, peer *node, s *serveClient, config string) error {
	// With IP forwarding on, the TUN can feed packets back through the outbound VIP hook.
	if !s.node.userspace {
		if err := sys.Sysctl(r.ctx, s.node.netns(), "net.ipv4.ip_forward=0"); err != nil {
			return err
		}
	}
	var conn net.Conn
	if err := sys.InNetnsThread(peer.netns(), func() error {
		var err error
		conn, err = net.DialTimeout("tcp", "100.100.10.20:4200", 3*time.Second)
		return err
	}); err != nil {
		return fmt.Errorf("dialing VIP port before removal: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "before"); err != nil {
		return err
	}
	var reply [len("before")]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "before" {
		return fail("VIP echo before port removal: %q, %v", reply, err)
	}
	if code, body, _, err := s.request(r.ctx, "POST", config, ""); err != nil || code != 200 {
		return fail("removing VIP port: %d %s %v", code, body, err)
	}
	if err := conn.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "after"); err != nil {
		return err
	}
	if n, err := conn.Read(reply[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		return fail("retired VIP port: wanted a timeout, got %q, %v", reply[:n], err)
	}
	r.record("vip.retired-port", "established connection timed out")
	return nil
}

func awaitVIPApproval(ctx context.Context, n *node) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		st, err := n.statusWithoutPeers(ctx)
		if err != nil {
			return false, err
		}
		if st.Self != nil && st.Self.CapMap[vipHostCapability] != nil {
			return true, nil
		}
		return false, nil
	})
}

func probeVIP(r scenarioRun, n *node, source, addr, unserved string, wantTimeout bool) error {
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	var output []byte
	err := sys.WaitFor(ctx, func() (bool, error) {
		var probeErr error
		var current []byte
		current, probeErr = sys.InNetns(ctx, n.netns(), "python3", "-c", serveVIPProbe, addr, unserved, fmt.Sprint(wantTimeout)).CombinedOutput()
		if len(current) > 0 {
			output = current
		}
		return probeErr == nil, nil
	})
	if err != nil {
		return fail("VIP %s traffic to %s: %s: %v", source, addr, output, err)
	}
	r.record("vip.traffic", map[string]string{"source": source, "addr": addr, "reply": strings.TrimSpace(string(output))})
	return nil
}

// An unrelated Host must still resolve to the handler selected by the service VIP.
const serveVIPProbe = `
import http.client, socket, sys
addr = sys.argv[1]
with socket.create_connection((addr, 4200), timeout=0.5) as conn:
    conn.sendall(b"test")
    assert conn.recv(4) == b"test"
client = http.client.HTTPConnection(addr, 4202, timeout=0.5)
client.request("GET", "/", headers={"Host": "node1.tail.test"})
response = client.getresponse()
assert response.status == 200
assert response.read() == b"service"
try:
    with socket.create_connection((addr, int(sys.argv[2])), timeout=0.25):
        raise AssertionError("VIP exposes an unconfigured loopback service")
except TimeoutError:
    pass
except OSError:
    if sys.argv[3] == "true":
        raise
print("TCP echo, HTTP service handler, unserved port unreachable")
`
