// Bulk TCP through kernel TUN for minutes while node1's daemon restarts every minute and
// the direct path is forced to DERP and back once: handshakes, rekeys and path changes
// under load, with no transfer allowed to stall. After a restart the peer keeps its old
// session until WireGuard gives up on it, so transfers may fail for up to tunSoakStall
// before the first one succeeds; after that every transfer must.

package scenario

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"
)

// Each transfer moves this much and must finish within tunSoakStall.
const (
	tunSoakBytes = 64 << 20
	tunSoakStall = 30 * time.Second
	tunSoakCycle = time.Minute
)

func init() {
	register(scenarioDef{name: "tun-soak", nodes: 2, byName: true, run: bodyRun(tunSoak)})
}

func tunSoak(r scenarioRun) error {
	cycles := 10
	if v := os.Getenv("TUN_SOAK_CYCLES"); v != "" {
		var err error
		if cycles, err = strconv.Atoi(v); err != nil || cycles < 2 {
			return fmt.Errorf("TUN_SOAK_CYCLES must be an integer of at least 2, got %q", v)
		}
	}
	addresses, err := r.ipv4s()
	if err != nil {
		return err
	}
	if err := tunBulkDirect(r.ctx, r.nodes[0], addresses[1]); err != nil {
		return err
	}
	r.record("direct", true)
	transfers := 0
	restarted := time.Time{}
	for cycle := range cycles {
		derp := cycle == cycles/2
		if derp {
			if err := changeDirectPath(r.ctx, "add", 0, 1); err != nil {
				return err
			}
		}
		end := time.Now().Add(tunSoakCycle)
		for time.Now().Before(end) {
			src := r.nodes[transfers%2]
			dst := r.nodes[1-transfers%2]
			err := tunSoakTransfer(r.ctx, src, dst, addresses[dst.index], cycle, derp)
			if err != nil && !restarted.IsZero() && time.Since(restarted) < tunSoakStall {
				// Pace transfer retries against the monotonic restart recovery window.
				time.Sleep(time.Second)
				continue
			}
			if err != nil {
				return err
			}
			if !restarted.IsZero() {
				fmt.Printf("TUN_SOAK_RECOVERED cycle=%d seconds=%.1f\n", cycle, time.Since(restarted).Seconds())
				restarted = time.Time{}
			}
			transfers++
		}
		if derp {
			if err := changeDirectPath(r.ctx, "del", 0, 1); err != nil {
				return err
			}
		}
		if cycle < cycles-1 {
			n := r.nodes[1]
			if err := n.restart(r.ctx, n.impl); err != nil {
				return err
			}
			restarted = time.Now()
		}
	}
	if err := tunBulkDirect(r.ctx, r.nodes[0], addresses[1]); err != nil {
		return err
	}
	fmt.Printf("TUN_SOAK cycles=%d transfers=%d\n", cycles, transfers)
	r.record("soak", "no stalled transfer")
	return nil
}

func tunSoakTransfer(ctx context.Context, src, dst *node, address string, cycle int, derp bool) error {
	ctx, cancel := context.WithTimeout(ctx, tunSoakStall)
	defer cancel()
	sink, stop, err := startTunBulkSink(ctx, dst, address)
	if err != nil {
		return err
	}
	defer stop()
	start := time.Now()
	if err := sendTunBulk(ctx, src, sink, 1, tunSoakBytes); err != nil {
		return fail("cycle %d node%d to node%d stalled or failed after %.1fs: %v",
			cycle, src.index, dst.index, time.Since(start).Seconds(), err)
	}
	elapsed := time.Since(start).Seconds()
	fmt.Printf("TUN_SOAK_TRANSFER cycle=%d src=%d derp=%t seconds=%.3f MBps=%.1f\n",
		cycle, src.index, derp, elapsed, tunSoakBytes/elapsed/1e6)
	return nil
}
