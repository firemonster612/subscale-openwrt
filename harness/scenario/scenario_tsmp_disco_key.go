// A restarted peer's new disco key reaches the other node only through WireGuard: control
// withholds every map update from node0, so only the TSMP disco key advertisement on the
// new session lets the two find a direct path again.

package scenario

import (
	"context"
	"fmt"
	"time"

	"tailscale.com/tailcfg"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "tsmp-disco-key", nodes: 2, run: bodyRun(withAddresses(tsmpDiscoKey))})
}

func tsmpDiscoKey(r scenarioRun) error {
	key0, err := r.nodes[0].nodeKey(r.ctx)
	if err != nil {
		return err
	}
	// A raw map response stops the automatic ones for good: node0 keeps node1's old disco key.
	if !r.t.control.AddRawMapResponse(key0, &tailcfg.MapResponse{KeepAlive: true}) {
		return fmt.Errorf("withhold node0's map updates")
	}
	n := r.nodes[1]
	if err := n.restart(r.ctx, n.impl); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		s, err := n.status(wait)
		return err == nil && s.BackendState == "Running", nil
	}); err != nil {
		return fail("node1 restart: %v", err)
	}
	// node1's traffic starts the new session, which carries its advertisement over DERP.
	pingCtx, stop := context.WithTimeout(r.ctx, 15*time.Second)
	err = sys.InNetns(pingCtx, n.netns(), "ping", "-c", "3", "-W", "2", r.addresses[0]).Run()
	stop()
	r.record("tsmp-disco-key.kernel-ping", err == nil)
	// Without the advertisement neither side opens the other's disco, so pings never go direct.
	for i, m := range r.nodes {
		pingCtx, stop := context.WithTimeout(r.ctx, 20*time.Second)
		_, _, code, err := m.cli(pingCtx, "ping", "-c", "10", "--timeout=1s", r.addresses[1-i])
		stop()
		r.record(fmt.Sprintf("tsmp-disco-key.node%d-direct", i), err == nil && code == 0)
	}
	const prefix = "magicsock_tsmp_disco_key_advertisement_"
	values, err := scrapeCounters(r.ctx, r.nodes[0], prefix+"received", prefix+"applied")
	if err != nil {
		return err
	}
	if values[0] < values[1] || values[1] == 0 {
		return fmt.Errorf("TSMP key change: received %d, applied %d", values[0], values[1])
	}
	values, err = scrapeCounters(r.ctx, n, prefix+"sent")
	if err != nil {
		return err
	}
	if values[0] == 0 {
		return fmt.Errorf("restarted peer did not advertise its disco key")
	}
	return sizedDiscoMetrics(r, n, r.addresses[0])
}

func sizedDiscoMetrics(r scenarioRun, n *node, target string) error {
	const count = "magicsock_disco_sent_peer_mtu_probes"
	const bytes = "magicsock_disco_sent_peer_mtu_probe_bytes"
	const maxMTU = "magicsock_max_peer_mtu_probed"
	before, err := scrapeCounters(r.ctx, n, count, bytes)
	if err != nil {
		return err
	}
	out, stderr, code, err := n.cli(r.ctx, "ping", "-c", "1", "--size=1000", target)
	if err != nil || code != 0 {
		return fmt.Errorf("sized disco ping: exit %d: %s %s %v", code, out, stderr, err)
	}
	after, err := scrapeCounters(r.ctx, n, count, bytes, maxMTU)
	if err != nil {
		return err
	}
	mtu := after[2]
	if mtu != 1028 && mtu != 1048 {
		return fmt.Errorf("1000-byte disco probe measured wire MTU %d", mtu)
	}
	if after[0] != before[0]+1 || after[1] != before[1]+mtu {
		return fmt.Errorf("sized disco probe: before %v, after %v", before, after)
	}
	return recordClientMetrics(r, n, "sized-disco-mtu", func(name string) bool {
		return name == maxMTU || name == fmt.Sprintf("magicsock_recv_disco_peer_mtu_probes_by_mtu_%d", mtu)
	})
}
