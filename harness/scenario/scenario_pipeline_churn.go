// Keep bidirectional TCP and LocalAPI running while the pipeline changes paths and peers.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"tailscale.com/tailcfg"

	"subscale/harness/sys"
)

const pipelineChurnDuration = time.Minute

// The reference keeps sending only over a direct path for trustUDPAddrDuration after its last
// pong (wgengine/magicsock/magicsock.go), so a blackholed path moves to DERP after that, plus a
// heartbeat (heartbeatInterval, 3s) and the probe ping's own 1s timeout.
const (
	referenceTrustUDPAddr = 6500 * time.Millisecond
	pipelineChurnToDERP   = referenceTrustUDPAddr + 3*time.Second + 2*time.Second
)

func init() {
	register(scenarioDef{name: "pipeline-churn", nodes: 2, byName: true,
		run: bodyRun(pipelineChurn),
		prepareNode: func(_ *scenarioRun, n *node) error {
			n.desktopMemory = true
			if n.level() == "" {
				n.env = append(n.env, "UTS_LEVEL=max")
			}
			return nil
		}})
}

func pipelineChurn(r scenarioRun) error {
	ips, err := r.ipv4s()
	if err != nil {
		return err
	}
	a, b := r.nodes[0], r.nodes[1]
	if a.impl != oursPair || b.impl != oursPair {
		return fmt.Errorf("pipeline-churn requires two ours daemons with the pipeline enabled")
	}
	for i, n := range r.nodes {
		if err := waitTunBulkPeers(r.ctx, n, 1); err != nil {
			return err
		}
		if err := tunBulkDirect(r.ctx, n, ips[1-i]); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(r.ctx, pipelineChurnDuration+20*time.Second)
	defer cancel()
	sinks := make([]string, len(r.nodes))
	for i, n := range r.nodes {
		sink, stop, err := startTunBulkSink(ctx, n, ips[i])
		if err != nil {
			return err
		}
		defer stop()
		sinks[i] = sink
	}
	// Establish WireGuard sessions before starting both TCP connections at once.
	for i, n := range r.nodes {
		if err := sendTunBulk(ctx, n, sinks[1-i], 1, 1<<20); err != nil {
			return fail("node%d TCP warmup: %v", i, err)
		}
	}
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	results := make(chan error, 5)
	for i, n := range r.nodes {
		go func() {
			cmd := sys.InNetns(ctx, n.netns(), self, "tun-bulk-send", sinks[1-i], "1", pipelineChurnDuration.String())
			if out, err := cmd.CombinedOutput(); err != nil {
				results <- fail("node%d TCP send: %v: %s", i, err, out)
				return
			}
			results <- nil
		}()
		go func() { results <- pipelineChurnWatch(ctx, n) }()
	}
	go func() { results <- pipelineChurnDisturb(r, ctx, ips[1]) }()
	var first error
	for i := range cap(results) {
		err := <-results
		if first == nil && err != nil {
			first = err
			cancel()
		}
		// Only successful transfers return nil while their context is still live.
		if i == 1 {
			cancel()
		}
	}
	if first != nil {
		return first
	}
	if err := pipelineChurnIdle(r.ctx, r.nodes); err != nil {
		return err
	}
	r.record("pipeline-churn", "both TCP payloads verified and both daemons idle")
	return nil
}

func pipelineChurnWatch(ctx context.Context, n *node) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			probe, cancel := context.WithTimeout(ctx, time.Second)
			_, err := n.status(probe)
			cancel()
			if err != nil && ctx.Err() == nil {
				return fail("node%d LocalAPI status within 1s: %v", n.index, err)
			}
		}
	}
}

func pipelineChurnDisturb(r scenarioRun, ctx context.Context, peerIP string) error {
	n, peer := r.nodes[0], r.nodes[1]
	cli := func(args ...string) error {
		out, stderr, code, err := n.cli(ctx, args...)
		if err != nil || code != 0 {
			return fail("node%d %v: exit %d: %v: %s%s", n.index, args, code, err, out, stderr)
		}
		return nil
	}
	// Changing a WAN address makes netmon rebind the UDP sockets even on builds
	// that omit the debug LocalAPI. Alternate add and delete on successive passes.
	addAddress := true
	steps := []struct {
		name string
		run  func() error
	}{
		{"rebind", func() error {
			op := "add"
			if !addAddress {
				op = "del"
			}
			addAddress = !addAddress
			return sys.IP(ctx, "-n", n.netns(), "addr", op, "192.0.2.1/32", "dev", "eth0")
		}},
		{"netmap", func() error { return pipelineChurnNetmap(r, ctx, n, peer) }},
		{"DERP and back", func() error { return pipelineChurnDERP(r, ctx, peerIP) }},
		{"down/up", func() error {
			if err := cli("down"); err != nil {
				return err
			}
			return cli(n.upArgs(r.t.url, 8*time.Second)...)
		}},
		{"rotate node key", func() error {
			old, err := n.nodeKey(ctx)
			if err != nil {
				return fail("node0 key before rotation: %v", err)
			}
			if err := cli(n.upArgs(r.t.url, 8*time.Second, "--force-reauth")...); err != nil {
				return err
			}
			current, err := n.nodeKey(ctx)
			if err != nil || current == old {
				return fail("node0 key after --force-reauth: old %v, current %v, error %v", old, current, err)
			}
			return nil
		}},
	}
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(3 * time.Second):
		}
		step := steps[i%len(steps)]
		fmt.Printf("pipeline-churn %s\n", step.name)
		if err := step.run(); err != nil && ctx.Err() == nil {
			return err
		}
	}
}

func pipelineChurnNetmap(r scenarioRun, ctx context.Context, n, peer *node) error {
	key, err := n.nodeKey(ctx)
	if err != nil {
		return fail("node0 key for netmap update: %v", err)
	}
	peerKey, err := peer.nodeKey(ctx)
	if err != nil {
		return fail("node1 key for netmap update: %v", err)
	}
	p := r.t.control.Node(peerKey)
	if p == nil {
		return fmt.Errorf("control has no node1")
	}
	changed := p.Clone()
	changed.Name = fmt.Sprintf("churn-%d.example.test.", time.Now().UnixNano())
	if !r.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{changed}}) {
		return fail("node0 has no live netmap stream for peer change")
	}
	return waitPeers(ctx, n, 3*time.Second, "changed peer name", func(status nodeStatus) bool {
		p := status.Peer[peerKey.String()]
		return p != nil && p.DNSName == changed.Name
	})
}

func pipelineChurnDERP(r scenarioRun, ctx context.Context, peerIP string) error {
	n := r.nodes[0]
	if err := changeDirectPath(ctx, "add", 0, 1); err != nil {
		return err
	}
	relay, cancel := context.WithTimeout(ctx, pipelineChurnToDERP)
	defer cancel()
	err := sys.WaitFor(relay, func() (bool, error) {
		out, _, _, err := n.cli(relay, "ping", "-c", "1", "--until-direct=false", "--timeout=1s", peerIP)
		return strings.Contains(out, " via DERP("), err
	})
	if err != nil {
		err = fail("pipeline-churn wait for DERP: %v", err)
	}
	if restore := changeDirectPath(r.ctx, "del", 0, 1); restore != nil || err != nil {
		return errors.Join(err, restore)
	}
	direct, cancelDirect := context.WithTimeout(ctx, 5*time.Second)
	defer cancelDirect()
	return tunBulkDirect(direct, n, peerIP)
}

func pipelineChurnIdle(ctx context.Context, nodes []*node) error {
	idle, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	want := 1
	if tsanRun() {
		// GCC's TSan runtime leaves a maintenance thread after the first pthread_create.
		want++
	}
	return sys.WaitFor(idle, func() (bool, error) {
		ready := true
		for _, n := range nodes {
			log, err := os.ReadFile(n.log.Name())
			if err != nil {
				return false, err
			}
			if strings.Contains(strings.ToLower(string(log)), "abort") {
				return false, fail("node%d logged an abort", n.index)
			}
			select {
			case <-n.done:
				return false, fail("node%d exited during pipeline churn: %v", n.index, n.err)
			default:
			}
			tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", n.cmd.Process.Pid))
			if err != nil {
				return false, fail("node%d threads: %v", n.index, err)
			}
			if len(tasks) != want {
				if idle.Err() != nil {
					return false, fail("node%d has %d threads 5s after traffic ended, want %d", n.index, len(tasks), want)
				}
				ready = false
			}
		}
		return ready, nil
	})
}
