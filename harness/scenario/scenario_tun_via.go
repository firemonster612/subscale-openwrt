// Check peer and local 4via6 traffic and Quad100's loopback port with kernel TUNs.

package scenario

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"subscale/harness/sys"
)

const tunViaLoopbackPort = "20443"

func init() {
	register(scenarioDef{name: "tun-4via6", nodes: 2, prepareNode: tunViaEnv, run: bodyRun(tunViaSubnet)})
}

func tunViaEnv(_ *scenarioRun, n *node) error {
	if n.index == 1 {
		n.env = append(n.env, "TS_DEBUG_NETSTACK_LOOPBACK_PORT="+tunViaLoopbackPort,
			"TS_4VIA6_ALLOW_LOCAL=127.0.0.2-127.0.0.3, 127.0.0.4/32, 127.0.0.5")
	}
	return nil
}

func tunViaSubnet(r scenarioRun) error {
	client, router := r.nodes[0], r.nodes[1]
	hostNS, err := tcpForwardHosts(r.ctx, r.t, router)
	if err != nil {
		return err
	}
	routes := []netip.Prefix{netip.MustParsePrefix(userspaceViaSubnet), netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:2a:7f00:0/120")}
	prefixes, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	if _, err := router.patchPrefs(r.ctx, fmt.Sprintf(`{"AdvertiseRoutesSet":true,"AdvertiseRoutes":%s}`, prefixes)); err != nil {
		return fmt.Errorf("advertise 4via6 routes: %w", err)
	}
	key, err := router.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	r.t.control.SetSubnetRoutes(key, routes)
	if _, err := client.patchPrefs(r.ctx, `{"RouteAllSet":true,"RouteAll":true}`); err != nil {
		return fmt.Errorf("accept 4via6 routes: %w", err)
	}
	if err := waitRoutes(r, client, "4via6", func(text string) bool {
		return strings.Contains(text, routes[0].String()+" dev ts0") &&
			strings.Contains(text, routes[1].String()+" dev ts0")
	}); err != nil {
		return err
	}
	if err := userspaceViaTCP(r, hostNS, client); err != nil {
		return err
	}
	if err := userspaceViaUDP(r, hostNS, client); err != nil {
		return err
	}
	if err := tunForwardEcho(r, router, hostNS, "10.123.0.2:0", userspaceViaHost); err != nil {
		return err
	}
	for _, n := range []*node{client, router} {
		if out, err := sys.InNetns(r.ctx, n.netns(), "ping", "-c", "1", "-W", "4", userspaceViaHost).CombinedOutput(); err != nil {
			return fail("node%d 4via6 ping: %v %s", n.index, err, out)
		}
	}
	r.record("4via6.local", "TCP and UDP echo from router, ICMP echo from peer and router")
	return tunViaLoopback(r, client, router)
}

func tunViaLoopback(r scenarioRun, client, router *node) error {
	for _, octet := range []string{"2", "4", "5"} {
		if err := tunForwardEcho(r, client, router.netns(), "127.0.0."+octet+":0",
			"fd7a:115c:a1e0:b1a:0:2a:7f00:"+octet); err != nil {
			return err
		}
	}
	address, stop, err := tcpForwardListen(r.ctx, router.netns(), "127.0.0.1", "-", "echo")
	if err != nil {
		return err
	}
	defer stop()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	denied := net.JoinHostPort("fd7a:115c:a1e0:b1a:0:2a:7f00:1", port)
	if err := tcpForwardProbe(r.ctx, client, tcpProbe{target: denied, identity: "-", mode: "refused", count: 1}); err != nil {
		return err
	}
	r.record("4via6.allow-local", "listed IPv4 range, CIDR and address forwarded, unlisted loopback refused")

	for _, a := range [][2]string{{"127.0.0.1", "100.100.100.100"}, {"::1", "fd7a:115c:a1e0::53"}} {
		if err := tunForwardEcho(r, router, router.netns(), net.JoinHostPort(a[0], tunViaLoopbackPort), a[1]); err != nil {
			return err
		}
	}
	r.record("quad100.loopback", "IPv4 and IPv6 TCP and UDP echo passed")
	return nil
}

func tunForwardEcho(r scenarioRun, client *node, ns, backend, via string) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	cmd := sys.InNetns(r.ctx, ns, self, "us-tcp-server", backend, "-", "echo")
	address, _, stopTCP, err := startReady(cmd)
	if err != nil {
		return err
	}
	defer stopTCP()
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return err
	}
	_, stopUDP, err := udpForwardListen(r.ctx, ns, net.JoinHostPort(host, port), "echo")
	if err != nil {
		return err
	}
	defer stopUDP()
	target := net.JoinHostPort(via, port)
	if err := tcpForwardProbe(r.ctx, client, tcpProbe{target: target, identity: "-", mode: "65536", count: 1}); err != nil {
		return err
	}
	if out, err := sys.InNetns(r.ctx, client.netns(), self, "us-udp-client", target, "1").CombinedOutput(); err != nil {
		return fail("UDP %s: %v %s", target, err, out)
	}
	return nil
}
