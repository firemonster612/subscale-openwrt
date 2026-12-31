// Own the isolated bridge, namespaces, test control, DERP, and STUN services.

package scenario

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

const bridgeIP = "10.99.0.1"

type topology struct {
	cleanup     []func()
	control     *testcontrol.Server
	url         string
	mu          sync.Mutex
	maps        map[key.NodePublic]map[string]bool
	streams     map[key.NodePublic]int // streaming map polls per node
	derpCertPin string
}

func (t *topology) close() {
	for i := len(t.cleanup) - 1; i >= 0; i-- {
		t.cleanup[i]()
	}
}

// newTopology fails rather than taking over existing bridge or namespace names.
func newTopology(ctx context.Context, count int) (_ *topology, err error) {
	t := &topology{maps: make(map[key.NodePublic]map[string]bool), streams: make(map[key.NodePublic]int)}
	defer func() {
		if err != nil {
			t.close()
		}
	}()
	if err := sys.IP(ctx, "link", "add", "tsbr0", "type", "bridge"); err != nil {
		return nil, err
	}
	t.cleanup = append(t.cleanup, func() { _ = sys.IP(context.Background(), "link", "del", "tsbr0") })
	for _, args := range [][]string{{"addr", "add", bridgeIP + "/24", "dev", "tsbr0"}, {"link", "set", "tsbr0", "up"}} {
		if err := sys.IP(ctx, args...); err != nil {
			return nil, err
		}
	}
	for i := 0; i < count; i++ {
		ns := netnsName(i)
		veth := fmt.Sprintf("tsv%d", i)
		deleteNetns, err := sys.AddNetns(ctx, ns)
		if err != nil {
			return nil, err
		}
		t.cleanup = append(t.cleanup, deleteNetns)
		// A new address on the TUN stays tentative until the kernel's addrconf work runs,
		// even though the TUN skips DAD (NOARP), and under load that takes long enough for a
		// daemon's PeerAPI bind to fail. The reference then falls back to a fake listener on
		// port 1. accept_dad and optimistic_dad do not shorten the window; nonlocal bind does.
		if err := sys.Sysctl(ctx, ns, "net.ipv6.ip_nonlocal_bind=1"); err != nil {
			return nil, err
		}
		if err := sys.IP(ctx, "link", "add", veth, "type", "veth", "peer", "name", "eth0", "netns", ns); err != nil {
			return nil, err
		}
		t.cleanup = append(t.cleanup, func() { _ = sys.IP(context.Background(), "link", "del", veth) })
		commands := [][]string{
			{"link", "set", veth, "master", "tsbr0"},
			{"link", "set", veth, "up"},
			{"-n", ns, "addr", "add", nodeLANIP(i) + "/24", "dev", "eth0"},
			{"-n", ns, "link", "set", "eth0", "up"},
			{"-n", ns, "link", "set", "lo", "up"},
			{"-n", ns, "route", "add", "default", "via", bridgeIP},
		}
		for _, args := range commands {
			if err := sys.IP(ctx, args...); err != nil {
				return nil, err
			}
		}
	}
	derp, err := sys.StartDERP(bridgeIP)
	if err != nil {
		return nil, err
	}
	t.cleanup = append(t.cleanup, derp.Close)
	t.derpCertPin = derp.CertPin
	t.control = &testcontrol.Server{DERPMap: derp.Map, Logf: logger.Discard, AllOnline: true, AllNodesSameUser: true}
	t.control.HoldMapRequest = func(req *tailcfg.MapRequest) func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.maps[req.NodeKey] == nil {
			t.maps[req.NodeKey] = make(map[string]bool)
		}
		if req.Stream {
			t.streams[req.NodeKey]++
		}
		// Counts and arrival order reflect endpoint discovery timing, not semantics.
		t.maps[req.NodeKey][jsonText(map[string]any{
			"Version": req.Version, "Stream": req.Stream, "OmitPeers": req.OmitPeers,
			"KeepAlive": req.KeepAlive, "Compress": req.Compress, "Netstack": slices.Contains(req.DebugFlags, "netstack"),
		})] = true
		return nil
	}
	server, err := sys.ListenServer(bridgeIP, t.control)
	if err != nil {
		return nil, err
	}
	t.control.HTTPTestServer = server
	server.Start()
	t.url = server.URL
	t.cleanup = append(t.cleanup, func() { server.CloseClientConnections(); server.Close() })
	return t, nil
}

func nodeLANIP(index int) string {
	return fmt.Sprintf("10.99.0.%d", 10+index)
}

// netnsName is the network namespace node index runs in.
func netnsName(index int) string {
	return fmt.Sprintf("tsn%d", index)
}

// changeDirectPath leaves control, DERP and STUN on the bridge reachable.
func changeDirectPath(ctx context.Context, operation string, a, b int) error {
	for _, dir := range [][2]int{{a, b}, {b, a}} {
		if err := sys.IP(ctx, "-n", netnsName(dir[0]), "route", operation, "blackhole", nodeLANIP(dir[1])+"/32"); err != nil {
			return err
		}
	}
	return nil
}

// mapStreams counts k's streaming map polls so far.
func (t *topology) mapStreams(k key.NodePublic) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.streams[k]
}

func debugSelfNode(t *topology, nodeKey key.NodePublic) *tailcfg.Node {
	self := t.control.Node(nodeKey).Clone()
	if self.CapMap == nil {
		self.CapMap = make(tailcfg.NodeCapMap)
	}
	self.CapMap["https://tailscale.com/cap/ssh"] = nil
	return self
}

// controlNode returns n as control registered it: the node whose Hostinfo carries
// n's hostname. ok is false until n has registered.
func (t *topology) controlNode(n *node) (_ *tailcfg.Node, ok bool) {
	for _, c := range t.control.AllNodes() {
		if c.Hostinfo.Hostname() == n.hostname() {
			return c, true
		}
	}
	return nil, false
}

// registeredNodeKey is n's node key at control, failing the scenario if n has not registered.
func (t *topology) registeredNodeKey(n *node) (key.NodePublic, error) {
	c, ok := t.controlNode(n)
	if !ok {
		return key.NodePublic{}, fail("control has no %s", n.hostname())
	}
	return c.Key, nil
}
