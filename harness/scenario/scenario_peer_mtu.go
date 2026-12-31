// Compare automatic disco probing over the topology's 1500-byte IPv4 links.

package scenario

import (
	"context"
	"fmt"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

func init() {
	register(scenarioDef{name: "peer-mtu", nodes: 2, matrix: matrixPairings, pingView: pingText,
		setup: func(r *scenarioRun) error {
			r.t.control.DefaultNodeCapabilities = &tailcfg.NodeCapMap{nodecap.PeerMTUEnable: nil}
			return nil
		}, run: bodyRun(withAddresses(peerMTU))})
}

func peerMTU(r scenarioRun) error {
	// Warm both direct paths, then ping from each node with the CLI.
	for i, n := range r.nodes {
		if err := pingUntilDirect(r.ctx, n, r.addresses[1-i]); err != nil {
			return err
		}
	}
	for i, n := range r.nodes {
		before, err := peerMTUCounters(r.ctx, n, make([]int64, 7))
		if err != nil {
			return err
		}
		out, code, err := r.observe(n, "ping", "-c", "1", r.addresses[1-i])
		if err != nil {
			return err
		}
		if stablePing(out, code) != "pong direct" {
			return fail("node%d: CLI ping did not return a direct pong: %s", i, out)
		}
		if _, err := peerMTUCounters(r.ctx, n, before); err != nil {
			return err
		}
		r.record(fmt.Sprintf("node%d.peer-mtu", i), true)
	}
	return nil
}

func peerMTUCounters(ctx context.Context, n *node, before []int64) ([]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var values []int64
	var lastErr error
	err := sys.WaitFor(ctx, func() (bool, error) {
		got, err := scrapeCounters(ctx, n, "magicsock_disco_sent_peer_mtu_probes",
			"magicsock_disco_sent_peer_mtu_probe_bytes", "magicsock_max_peer_mtu_probed",
			"magicsock_recv_disco_peer_mtu_probes_by_mtu_1280", "magicsock_recv_disco_peer_mtu_probes_by_mtu_1360",
			"magicsock_recv_disco_peer_mtu_probes_by_mtu_1400", "magicsock_recv_disco_peer_mtu_probes_by_mtu_1500")
		if err != nil {
			if ctx.Err() == nil {
				lastErr = err
			}
			return false, nil
		}
		values, lastErr = got, nil
		// The CLI returns on the first pong. Wait for the remaining reachable sizes.
		for i := 3; i < len(values); i++ {
			if values[i] <= before[i] {
				return false, nil
			}
		}
		return values[0] > before[0] && values[1] > before[1] && values[2] == 1500, nil
	})
	if err != nil {
		return nil, fail("node%d: waiting for MTU probe replies after %v: got %v (%v)", n.index, before, values, lastErr)
	}
	return values, nil
}
