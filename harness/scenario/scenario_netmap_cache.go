// Exercise cache startup with the coordination port blocked and DERP still reachable.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const (
	netmapCache      = "netmap-cache"
	netmapCacheLarge = "netmap-cache-1k"
	cacheGrant       = "cache-network-maps"
	cacheProbe       = "netmap-cache-scenario"
)

var cacheDNSRecord = tailcfg.DNSRecord{Name: "offline-cache.example.", Type: "A", Value: "192.0.2.11"}

func init() {
	// netmap-cache removes one synthetic peer and moves the other without disrupting the real peer's relay.
	register(netmapCacheChecks{peers: 3, peerDeltas: true}.definition(netmapCache),
		netmapCacheChecks{peers: peersLarge}.definition(netmapCacheLarge))
}

type cacheConnection bool

const (
	cacheOnline  cacheConnection = false
	cacheOffline cacheConnection = true
)

type cacheRun struct {
	scenarioRun
	n       *node
	key     key.NodePublic
	port    string
	offline cacheConnection
	peers   int
	removed *tailcfg.Node
	moved   *tailcfg.Node
}

type cacheView struct {
	Cached    bool
	AllCaps   []string
	SSHPolicy *tailcfg.SSHPolicy
	Peers     []struct {
		ID       tailcfg.NodeID
		HomeDERP tailcfg.DERPRegionID
	}
}

func (c *cacheRun) debug(ctx context.Context) (cacheView, bool, error) {
	var view cacheView
	code, body, err := c.n.localAPIRequest(ctx, "POST", "/localapi/v0/debug?action=current-netmap", "")
	if err != nil || code != 200 {
		return view, false, err
	}
	err = json.Unmarshal([]byte(body), &view)
	return view, true, err
}

type cacheMapState struct {
	cached, granted bool
}

func (c *cacheRun) waitMap(want cacheMapState) error {
	ctx, cancel := context.WithTimeout(c.ctx, 25*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		view, ok, err := c.debug(ctx)
		return ok && view.Cached == want.cached && slices.Contains(view.AllCaps, cacheProbe) &&
			slices.Contains(view.AllCaps, cacheGrant) == want.granted, err
	})
}

func (c *cacheRun) caps(grant bool) {
	caps := tailcfg.NodeCapMap{cacheProbe: nil}
	if grant {
		caps[cacheGrant] = nil
	}
	c.t.control.SetNodeCapMap(c.key, caps)
}

func (c *cacheRun) restart(offline cacheConnection) error {
	c.n.stop()
	if err := c.setOffline(offline); err != nil {
		return err
	}
	return c.n.start(c.ctx, c.n.impl)
}

func (c *cacheRun) setOffline(offline cacheConnection) error {
	if c.offline == offline {
		return nil
	}
	action := "-D"
	if offline {
		action = "-A"
	}
	cmd := sys.InNetns(c.ctx, c.n.netns(), "iptables", action, "OUTPUT", "-p", "tcp",
		"--dport", c.port, "-j", "REJECT")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fail("block control=%t: %v: %s", offline, err, out)
	}
	c.offline = offline
	return nil
}

func (c *cacheRun) snapshot(label string) error {
	out, stderr, code, err := c.n.cli(c.ctx, "status", "--json")
	if err != nil || code != 0 {
		return fail("%s status: exit %d: %v: %s", label, code, err, stderr)
	}
	s, err := decodeStatus(out)
	if err != nil {
		return err
	}
	view, _, err := c.debug(c.ctx)
	if err != nil {
		return err
	}
	type peer struct {
		Name      string
		Addresses []string
	}
	sorted, err := sortedPeers(s.Peer, func(p nodePeerStatus) string { return p.HostName })
	if err != nil {
		return fail("%s %v", label, err)
	}
	peers := make([]peer, len(sorted))
	for i, p := range sorted {
		peers[i] = peer{p.HostName, p.TailscaleIPs}
	}
	var addresses []string
	if s.Self != nil {
		addresses = s.Self.TailscaleIPs
	}
	c.record(label, map[string]any{
		"State": s.BackendState, "Addresses": addresses, "Peers": peers, "Cached": view.Cached,
	})
	return nil
}

func (c *cacheRun) online() error {
	if err := c.restart(cacheOnline); err != nil {
		return err
	}
	return c.waitLive()
}

func (c *cacheRun) waitLive() error {
	if err := c.waitMap(cacheMapState{granted: true}); err != nil {
		return err
	}
	return waitPeers(c.ctx, c.n, 30*time.Second, "live peers", func(v nodeStatus) bool {
		return v.BackendState == "Running" && len(v.Peer) == c.peers && v.realHomes() == 1
	})
}

func (c *cacheRun) offlineSnapshot(label, state string) error {
	before := c.t.mapStreams(c.key)
	if err := c.restart(cacheOffline); err != nil {
		return err
	}
	if state != "" {
		if err := waitPeers(c.ctx, c.n, 25*time.Second, "offline "+state, func(v nodeStatus) bool {
			return v.BackendState == state
		}); err != nil {
			return err
		}
	}
	if c.t.mapStreams(c.key) != before {
		return fail("node0 reached control during %s", label)
	}
	return c.snapshot(label)
}

func (c *cacheRun) bootCached(label string, impl pairing) error {
	size, err := c.cacheBytes()
	if err != nil || size == 0 {
		return fail("cache size %d: %v", size, err)
	}
	fmt.Printf("%s: %d peers, cache %d bytes\n", c.n.dir, c.peers, size)
	before := c.t.mapStreams(c.key)
	c.n.stop()
	if err := c.setOffline(cacheOffline); err != nil {
		return err
	}
	if err := c.n.start(c.ctx, impl); err != nil {
		return err
	}
	if err := c.waitMap(cacheMapState{cached: true, granted: true}); err != nil {
		return fmt.Errorf("cached map: %w", err)
	}
	peer := c.nodes[1]
	ip, err := peer.ipv4(c.ctx)
	if err != nil {
		return fail("node1 address: %v", err)
	}
	out, stderr, code, err := c.n.cli(c.ctx, "ping", "--tsmp", "-c", "12", "--timeout=1s",
		"--until-direct=false", ip)
	if err != nil || code != 0 || !strings.Contains(out, "pong from") {
		return fail("cached TSMP: exit %d: %v: %s %s", code, err, out, stderr)
	}
	if c.t.mapStreams(c.key) != before {
		return fail("node0 reached control while replaying its cache")
	}
	c.record(label+".ping", "pong")
	if err := waitPeers(c.ctx, c.n, 25*time.Second, "cached peers", func(v nodeStatus) bool {
		return v.BackendState == "Running" && len(v.Peer) == c.peers
	}); err != nil {
		return err
	}
	return c.snapshot(label + ".restart")
}

func (c *cacheRun) preparePeerDeltas() error {
	for _, n := range c.t.control.AllNodes() {
		switch n.Name {
		case "bulk-peer-1":
			c.removed = n
		case "bulk-peer-2":
			c.moved = n
		}
	}
	if c.removed == nil || c.moved == nil {
		return fail("missing synthetic peers for cache updates")
	}
	c.moved.HomeDERP = 1
	c.t.control.UpdateNode(c.moved)
	return nil
}

func (c *cacheRun) changePeers() error {
	ctl := c.t.control
	if !ctl.AddRawMapResponse(c.key, &tailcfg.MapResponse{PeersRemoved: []tailcfg.NodeID{c.removed.ID}}) {
		return fail("cannot deliver peer removal to the live poll")
	}
	ctl.RemoveNode(c.removed.Key)
	c.moved.HomeDERP = 2
	if !ctl.AddRawMapResponse(c.key, &tailcfg.MapResponse{PeersChangedPatch: []*tailcfg.PeerChange{{
		NodeID: c.moved.ID, DERPRegion: c.moved.HomeDERP,
	}}}) {
		return fail("cannot deliver peer home relay change to the live poll")
	}
	ctl.UpdateNode(c.moved)
	c.peers--
	return c.waitPeerDeltas(peerDeltaState{})
}

type peerDeltaState struct {
	cached, restored bool
}

func (c *cacheRun) waitPeerDeltas(want peerDeltaState) error {
	ctx, cancel := context.WithTimeout(c.ctx, 12*time.Second)
	defer cancel()
	var home tailcfg.DERPRegionID
	var present bool
	err := sys.WaitFor(ctx, func() (bool, error) {
		view, ok, err := c.debug(ctx)
		if !ok || err != nil {
			return false, err
		}
		home, present = 0, false
		for _, p := range view.Peers {
			if p.ID == c.moved.ID {
				home = p.HomeDERP
			}
			present = present || p.ID == c.removed.ID
		}
		return view.Cached == want.cached && present == want.restored && home == c.moved.HomeDERP, nil
	})
	if err != nil {
		return fail("peer deltas (cached=%t): removed peer present=%t, moved peer home=%d: %v",
			want.cached, present, home, err)
	}
	return nil
}

func (c *cacheRun) replayAfterReconnect() error {
	before := c.t.mapStreams(c.key)
	c.t.control.ResumeAutomaticMapResponses(c.key)
	c.t.control.UpdateNode(c.removed)
	c.peers++
	if err := c.setOffline(cacheOnline); err != nil {
		return err
	}
	if err := c.waitLive(); err != nil {
		return err
	}
	if c.t.mapStreams(c.key) <= before {
		return fail("node0 did not open a new map poll")
	}
	if err := c.waitPeerDeltas(peerDeltaState{restored: true}); err != nil {
		return err
	}
	if err := c.bootCached("reconnected", c.n.impl); err != nil {
		return err
	}
	return c.waitPeerDeltas(peerDeltaState{cached: true, restored: true})
}

type netmapCacheChecks struct {
	peers      int
	peerDeltas bool
}

func (checks netmapCacheChecks) definition(name string) scenarioDef {
	return scenarioDef{name: name, nodes: 2, setup: syntheticPeers(checks.peers - 1), run: bodyRun(checks.run)}
}

func (checks netmapCacheChecks) run(r scenarioRun) error {
	u, err := url.Parse(r.t.url)
	if err != nil {
		return err
	}
	c := &cacheRun{scenarioRun: r, n: r.nodes[0], port: u.Port(), peers: checks.peers}
	if c.key, err = r.t.registeredNodeKey(c.n); err != nil {
		return err
	}
	c.caps(false)
	if err := c.waitMap(cacheMapState{}); err != nil {
		return err
	}
	if err := c.recorded(false); err != nil {
		return err
	}
	if checks.peerDeltas {
		if err := c.offlineSnapshot("no-attribute", "NoState"); err != nil {
			return err
		}
		if err := c.preparePeerDeltas(); err != nil {
			return err
		}
		c.t.control.AddDNSRecords(cacheDNSRecord)
		c.t.control.SetSSHPolicy(sshCheckPolicy(&tailcfg.SSHAction{Accept: true}))
	}
	c.caps(true)
	if err := c.online(); err != nil {
		return err
	}
	omitted, err := c.n.omits("cachenetmap")
	if err != nil {
		return err
	}
	if omitted {
		if err := c.recorded(false); err != nil {
			return err
		}
		return c.offlineSnapshot("cache-omitted", "NoState")
	}
	if err := c.recorded(true); err != nil {
		return err
	}
	if checks.peerDeltas {
		if err := c.changePeers(); err != nil {
			return err
		}
	}
	if err := c.bootCached("cached", c.n.impl); err != nil || !checks.peerDeltas {
		return err
	}
	if err := c.waitPeerDeltas(peerDeltaState{cached: true}); err != nil {
		return err
	}
	if err := c.replayAfterReconnect(); err != nil {
		return err
	}
	original := c.n.impl
	dns, err := c.offlineConfig()
	if err != nil {
		return err
	}
	if err := c.bootCached("cross-cache", original.otherDaemon()); err != nil {
		return err
	}
	crossDNS, err := c.offlineConfig()
	if err != nil {
		return err
	}
	if dns != crossDNS {
		return fail("cross-cache DNS config changed: %s -> %s", dns, crossDNS)
	}
	return c.crossChecks(original)
}

func (c *cacheRun) offlineConfig() (string, error) {
	code, body, err := c.n.localAPIRequest(c.ctx, "GET", "/localapi/v0/dns-config", "")
	if err != nil || code != 200 {
		return "", fail("cache DNS config: HTTP %d: %v", code, err)
	}
	var dns tailcfg.DNSConfig
	if err := json.Unmarshal([]byte(body), &dns); err != nil {
		return "", err
	}
	if !slices.Contains(dns.ExtraRecords, cacheDNSRecord) {
		return "", fail("cache DNS config has no %s", cacheDNSRecord.Name)
	}
	view, ok, err := c.debug(c.ctx)
	if err != nil || !ok || view.SSHPolicy == nil || len(view.SSHPolicy.Rules) == 0 {
		return "", fail("cache SSH policy is missing: %v", err)
	}
	return jsonText(dns), nil
}

func (c *cacheRun) crossChecks(original pairing) error {
	c.n.stop()
	if err := c.setOffline(cacheOnline); err != nil {
		return err
	}
	if err := c.n.start(c.ctx, original); err != nil {
		return err
	}
	if err := c.waitLive(); err != nil {
		return err
	}
	if err := c.snapshot("live.replaced"); err != nil {
		return err
	}
	c.caps(false)
	if err := c.waitMap(cacheMapState{}); err != nil {
		return err
	}
	if err := c.recorded(false); err != nil {
		return err
	}
	if err := c.offlineSnapshot("attribute-removed", "NoState"); err != nil {
		return err
	}

	c.caps(true)
	if err := c.rebuild(); err != nil {
		return err
	}
	if _, err := c.command(c.n, "debug", "clear-netmap-cache"); err != nil {
		return err
	}
	if err := c.recorded(false); err != nil {
		return err
	}
	if err := c.offlineSnapshot("clear", "NoState"); err != nil {
		return err
	}

	if err := c.rebuild(); err != nil {
		return err
	}
	if !c.t.control.ExpireNodeKey(c.key) {
		return fail("could not expire node0")
	}
	if err := waitPeers(c.ctx, c.n, 25*time.Second, "live key expiry", func(v nodeStatus) bool {
		return v.BackendState == "NeedsLogin"
	}); err != nil {
		return err
	}
	if err := c.offlineSnapshot("expired-key", "NeedsLogin"); err != nil {
		return err
	}

	if err := c.restart(cacheOnline); err != nil {
		return err
	}
	if _, err := c.command(c.n, "logout"); err != nil {
		return err
	}
	if c.n.impl.daemon == oursImpl {
		if err := c.recorded(false); err != nil {
			return err
		}
	}
	return c.offlineSnapshot("logout", "")
}

func (c *cacheRun) rebuild() error {
	if err := c.online(); err != nil {
		return err
	}
	return c.recorded(true)
}
