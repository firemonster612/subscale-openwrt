// Sample one daemon as it starts, idles in a small tailnet, and rests after a transfer.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tailscale.com/types/key"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

const (
	everydayName  = "memory-everyday"
	everydayPeers = 12
	everydayIdle  = 15 * time.Second
)

var everydayStates = [...]string{"waiting-for-login", "idle-small-tailnet", "after-transfer"}

type everydaySamples [len(everydayStates)]memory.RSS

func init() {
	register(scenarioDef{name: everydayName, nodes: 2, byName: true,
		setup: syntheticPeers(everydayPeers - 1), run: idleRun(sampleEveryday)})
}

func sampleEveryday(r scenarioRun) error {
	n := r.nodes[0]
	if n.impl.daemon != oursImpl {
		return fmt.Errorf("%s measures the ours daemon", everydayName)
	}
	var samples everydaySamples
	var err error
	samples[0], err = rssAfter(r.ctx, n, n.started.Add(5*time.Second))
	if err != nil {
		return fmt.Errorf("%s: %w", everydayStates[0], err)
	}
	samples[1], err = everydayIdleRSS(r, n)
	if err != nil {
		return fmt.Errorf("%s: %w", everydayStates[1], err)
	}
	if err := everydayTransfer(r); err != nil {
		return err
	}
	samples[2], err = rssAfter(r.ctx, n, time.Now().Add(everydayIdle))
	if err != nil {
		return fmt.Errorf("%s: %w", everydayStates[2], err)
	}
	data, err := json.Marshal(samples)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(r.out, everydayName+".json"), data, 0o644)
}

func rssAfter(ctx context.Context, n *node, deadline time.Time) (memory.RSS, error) {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return memory.RSS{}, ctx.Err()
	case <-n.done:
		return memory.RSS{}, fmt.Errorf("node%d exited: %v", n.index, n.err)
	case <-timer.C:
		return n.memory.CurrentRSS()
	}
}

func everydayIdleRSS(r scenarioRun, n *node) (memory.RSS, error) {
	var maps sync.Map // node key => time of the last streamed map
	r.t.control.ObserveStreamMap = func(k key.NodePublic) { maps.Store(k, time.Now()) }
	if err := r.upAll(); err != nil {
		return memory.RSS{}, err
	}
	if err := waitPeers(r.ctx, n, 20*time.Second, "12 peers and the real peer's DERP home", func(s nodeStatus) bool {
		return len(s.Peer) == everydayPeers && s.realHomes() == len(r.nodes)-1
	}); err != nil {
		return memory.RSS{}, err
	}
	k, err := r.t.registeredNodeKey(n)
	if err != nil {
		return memory.RSS{}, err
	}
	wait, cancel := context.WithTimeout(r.ctx, 45*time.Second)
	defer cancel()
	var sample memory.RSS
	err = sys.WaitForDelay(wait, func() (bool, error) {
		last, ok := maps.Load(k)
		if !ok || time.Since(last.(time.Time)) < everydayIdle {
			return false, nil
		}
		current, err := n.memory.CurrentRSS()
		sample = current
		latest, _ := maps.Load(k)
		return last == latest, err
	}, 10*time.Millisecond)
	return sample, err
}

func everydayTransfer(r scenarioRun) error {
	src, dst := r.nodes[0], r.nodes[1]
	address, err := dst.ipv4(r.ctx)
	if err != nil {
		return err
	}
	if err := tunBulkDirect(r.ctx, src, address); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, time.Minute)
	defer cancel()
	sink, stop, err := startTunBulkSink(ctx, dst, address)
	if err != nil {
		return err
	}
	defer stop()
	return sendTunBulk(ctx, src, sink, 1, 1<<30)
}
