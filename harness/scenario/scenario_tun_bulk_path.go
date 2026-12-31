// Keep a TCP transfer alive as the direct route disappears and returns.

package scenario

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"subscale/harness/sys"
)

// Long enough for the relay to take over and the direct path to return on any machine: a fixed
// size can finish first on a fast one.
const tunBulkPathDuration = 30 * time.Second

func init() {
	register(scenarioDef{name: "tun-bulk-path", nodes: 2, byName: true, desktopAtMax: true,
		run: bodyRun(tunBulkPath),
		prepareNode: func(_ *scenarioRun, n *node) error {
			if os.Getenv("UTS_CRYPTO_WORKERS") == "" {
				n.env = append(n.env, "UTS_CRYPTO_WORKERS=1")
			}
			return nil
		}})
}

func tunBulkPath(r scenarioRun) error {
	ips, err := r.ipv4s()
	if err != nil {
		return err
	}
	src, dst := r.nodes[0], r.nodes[1]
	if err := tunBulkDirect(r.ctx, src, ips[1]); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, time.Minute)
	defer cancel()
	address, stop, err := startTunBulkSink(ctx, dst, ips[1])
	if err != nil {
		return err
	}
	defer stop()
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	cmd := sys.InNetns(ctx, src.netns(), self, "tun-bulk-send", address, "1", tunBulkPathDuration.String())
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	if err := waitTunBulkProgress(ctx, dst, cmd.Process.Pid, 64<<20); err != nil {
		return fmt.Errorf("initial direct transfer: %w", err)
	}
	if err := changeDirectPath(ctx, "add", 0, 1); err != nil {
		return err
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		out, _, _, err := src.cli(ctx, "ping", "-c", "1", "--until-direct=false", "--timeout=1s", ips[1])
		return strings.Contains(out, " via DERP("), err
	}); err != nil {
		return fmt.Errorf("wait for DERP during transfer: %w", err)
	}
	if err := waitTunBulkProgress(ctx, dst, cmd.Process.Pid, 1<<20); err != nil {
		return fmt.Errorf("relay transfer: %w", err)
	}
	if err := changeDirectPath(ctx, "del", 0, 1); err != nil {
		return err
	}
	if err := tunBulkDirect(ctx, src, ips[1]); err != nil {
		return err
	}
	if err := waitTunBulkProgress(ctx, dst, cmd.Process.Pid, 1<<20); err != nil {
		return fmt.Errorf("restored direct transfer: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		return err
	}
	r.record("direct-derp-direct", "TCP payload verified")
	return nil
}

// The receiver's ts0 receive counter tracks packets delivered toward the TCP sink.
func waitTunBulkProgress(ctx context.Context, dst *node, sender int, bytes uint64) error {
	before, err := tunBulkCounters(dst)
	if err != nil {
		return err
	}
	return sys.WaitForDelay(ctx, func() (bool, error) {
		if sys.Exited(sender) {
			return false, fmt.Errorf("sender exited before receiver made progress")
		}
		current, err := tunBulkCounters(dst)
		if err != nil {
			return false, err
		}
		return current[0].rxBytes >= before[0].rxBytes+bytes, nil
	}, 10*time.Millisecond)
}
