// Observe network recovery, settled control endpoints, and policy-rule repair.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func init() {
	register(scenarioDef{name: "netmon", nodes: 2, line: dropCLILines, cross: crossEvery, run: preparedRun(netmonSetup)})
}

func netmonSetup(r *scenarioRun) (bodyRun, error) {
	c := prepareNetmon(r.t)
	return withAddresses(func(r scenarioRun) error { return c.run(r) }), nil
}

// dropCLILines keeps the up commands out of the transcript.
func dropCLILines(key, raw string, normalize func(string) string) (string, bool) {
	if strings.HasSuffix(key, ".cli") {
		return "", false
	}
	return normalize(raw), true
}

type netmonCapture struct {
	mu        sync.Mutex
	endpoints map[key.NodePublic][]string
	changes   uint
	changed   time.Time
}

func prepareNetmon(t *topology) *netmonCapture {
	c := &netmonCapture{endpoints: make(map[key.NodePublic][]string), changed: time.Now()}
	previous := t.control.HoldMapRequest
	t.control.HoldMapRequest = func(req *tailcfg.MapRequest) func() {
		// Modern streaming map requests are read-only; updates arrive separately.
		if !req.Stream {
			endpoints := make([]string, 0, len(req.Endpoints))
			for _, ep := range req.Endpoints {
				endpoints = append(endpoints, ep.String())
			}
			slices.Sort(endpoints)
			c.mu.Lock()
			if !slices.Equal(c.endpoints[req.NodeKey], endpoints) {
				c.endpoints[req.NodeKey] = endpoints
				c.changes++
				c.changed = time.Now()
			}
			c.mu.Unlock()
		}
		return previous(req)
	}
	return c
}

// settle waits for quiet and, when given, a complete sorted list of endpoint prefixes.
func (c *netmonCapture) settle(ctx context.Context, expect ...string) error {
	// DERP retries can postpone the successful periodic re-STUN by about 40 s.
	wait, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return sys.WaitFor(wait, func() (bool, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.endpoints) != 2 || time.Since(c.changed) < 2*time.Second {
			return false, nil
		}
		if len(expect) == 0 {
			return true, nil
		}
		for _, endpoints := range c.endpoints {
			if len(endpoints) != len(expect) {
				continue
			}
			match := true
			for i, prefix := range expect {
				match = match && strings.HasPrefix(endpoints[i], prefix)
			}
			if match {
				return true, nil
			}
		}
		return false, nil
	})
}

func (c *netmonCapture) count() uint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changes
}

func (c *netmonCapture) record(r scenarioRun, label string) {
	for _, node := range r.t.control.AllNodes() {
		endpoints := make([]string, 0, len(node.Endpoints))
		for _, ep := range node.Endpoints {
			endpoints = append(endpoints, ep.String())
		}
		slices.Sort(endpoints)
		r.record(label+"."+node.Hostinfo.Hostname()+".endpoints", endpoints)
	}
}

func netmonRules(ctx context.Context, n *node) (string, error) {
	var rules strings.Builder
	for _, family := range []string{"-4", "-6"} {
		raw, err := policyRules(ctx, n, family)
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(raw, "\n") {
			for _, pref := range []string{"5210:", "5230:", "5250:", "5270:"} {
				if strings.HasPrefix(line, pref) {
					rules.WriteString(family + " " + line + "\n")
				}
			}
		}
	}
	return rules.String(), nil
}

// Compare recovery with this run's reference baseline. The reference itself varies by
// up to 1.5 s between runs (a default-route change can take 1-1.5 s or milliseconds),
// so allow 3 s on top. Durations are artifacts, never transcript values.
func netmonRecoveryBudget(n *node) (map[string]time.Duration, error) {
	out := filepath.Dir(n.dir)
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(out), "baseline", "recovery.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var limits map[string]time.Duration
	if err := json.Unmarshal(raw, &limits); err != nil {
		return nil, err
	}
	return limits, nil
}

func (c *netmonCapture) run(r scenarioRun) error {
	n := r.nodes[0]
	limits, err := netmonRecoveryBudget(n)
	if err != nil {
		return err
	}
	measured := make(map[string]time.Duration)
	defer func() {
		raw, marshalErr := json.Marshal(measured)
		if marshalErr == nil {
			_ = os.WriteFile(filepath.Join(filepath.Dir(n.dir), "recovery.json"), raw, 0644)
		}
	}()
	if err := c.settle(r.ctx); err != nil {
		return err
	}
	// Keep real encrypted traffic active throughout every mutation.
	trafficCtx, cancelTraffic := context.WithCancel(r.ctx)
	traffic := sys.InNetns(trafficCtx, n.netns(), "ping", "-i", "0.1", r.addresses[1])
	traffic.Stdout, traffic.Stderr = io.Discard, io.Discard
	if err := traffic.Start(); err != nil {
		cancelTraffic()
		return err
	}
	defer func() { cancelTraffic(); _ = traffic.Wait() }()
	var expect []string
	recover := func(label string) error {
		budget := 15 * time.Second
		if reference, ok := limits[label]; ok {
			budget = reference + 3*time.Second
		}
		wait, cancel := context.WithTimeout(r.ctx, budget)
		defer cancel()
		start := time.Now()
		err := sys.WaitFor(wait, func() (bool, error) {
			probe, stop := context.WithTimeout(wait, time.Second)
			defer stop()
			return sys.InNetns(probe, n.netns(), "ping", "-c", "1", "-W", "1", r.addresses[1]).Run() == nil, nil
		})
		measured[label] = time.Since(start)
		r.record(label+".ping", err == nil)
		if err != nil {
			return fail("%s recovery exceeded %v: %v", label, budget, err)
		}
		settleStart := time.Now()
		if err := sys.WaitFor(r.ctx, func() (bool, error) { return time.Since(settleStart) >= 3*time.Second, nil }); err != nil {
			return err
		}
		if err := c.settle(r.ctx, expect...); err != nil {
			return err
		}
		c.record(r, label)
		return nil
	}
	if err := recover("initial"); err != nil {
		return err
	}
	if err := netmonDefaultRoute(r.ctx, r.t, n); err != nil {
		return err
	}
	// A timed-out STUN round can publish cached eth0 plus both local addresses.
	// Wait for the completed round's two endpoints, not that quiet transient set.
	expect = []string{"10.99.0.10:", "10.99.0.20:"}
	if err := recover("default-route"); err != nil {
		return err
	}
	expect = nil
	if err := c.unrelated(r, n, recover); err != nil {
		return err
	}
	if err := netmonWANFlap(r.ctx, n, recover); err != nil {
		return err
	}
	return netmonRestoreRules(r, n, recover)
}

func netmonDefaultRoute(ctx context.Context, t *topology, n *node) error {
	// A second WAN can own the default route while the control server stays
	// reachable on eth0. Both addresses must remain advertised after settling.
	if err := sys.IP(ctx, "link", "add", "tsv0b", "type", "veth", "peer", "name", "eth1", "netns", n.netns()); err != nil {
		return err
	}
	t.cleanup = append(t.cleanup, func() { _ = sys.IP(context.Background(), "link", "del", "tsv0b") })
	for _, args := range [][]string{
		{"link", "set", "tsv0b", "master", "tsbr0"},
		{"link", "set", "tsv0b", "up"},
		{"-n", n.netns(), "addr", "add", "10.99.0.20/24", "dev", "eth1"},
		{"-n", n.netns(), "link", "set", "eth1", "up"},
		{"-n", n.netns(), "route", "replace", "default", "via", bridgeIP, "dev", "eth1"},
	} {
		if err := sys.IP(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}

func (c *netmonCapture) unrelated(r scenarioRun, n *node, recover func(string) error) error {
	// No usable addresses: this interface is minor, including its link-local IPv6.
	before := c.count()
	for _, args := range [][]string{
		{"link", "add", "unrelated", "type", "dummy"},
		{"link", "set", "unrelated", "up"},
	} {
		if err := sys.IP(r.ctx, append([]string{"-n", n.netns()}, args...)...); err != nil {
			return err
		}
	}
	if err := recover("unrelated-add"); err != nil {
		return err
	}
	// Wait beyond the reference debounce even if no endpoint update occurred.
	if err := sys.WaitFor(r.ctx, func() (bool, error) { return time.Since(c.changedAt()) >= 3*time.Second, nil }); err != nil {
		return err
	}
	if err := sys.IP(r.ctx, "-n", n.netns(), "link", "del", "unrelated"); err != nil {
		return err
	}
	if err := recover("unrelated-remove"); err != nil {
		return err
	}
	r.record("unrelated.no-endpoint-churn", c.count() == before)
	if c.count() != before {
		return fail("unrelated interface changed advertised endpoints")
	}
	return nil
}

func netmonWANFlap(ctx context.Context, n *node, recover func(string) error) error {
	// Flap the original WAN, which carries the active peer/control traffic.
	if err := sys.IP(ctx, "-n", n.netns(), "link", "set", "eth0", "down"); err != nil {
		return err
	}
	// Let netmon observe the down state, rather than coalescing the whole flap.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(1500 * time.Millisecond):
	}
	if err := sys.IP(ctx, "-n", n.netns(), "link", "set", "eth0", "up"); err != nil {
		return err
	}
	if err := recover("wan-flap"); err != nil {
		return err
	}
	return nil
}

func netmonRestoreRules(r scenarioRun, n *node, recover func(string) error) error {
	rules, err := netmonRules(r.ctx, n)
	if err != nil {
		return err
	}
	if strings.Count(rules, "\n") != 8 {
		return fail("expected eight policy rules: %q", rules)
	}
	for _, family := range []string{"-4", "-6"} {
		for _, pref := range []string{"5210", "5230", "5250", "5270"} {
			if err := sys.IP(r.ctx, "-n", n.netns(), family, "rule", "del", "pref", pref); err != nil {
				return err
			}
		}
	}
	wait, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	err = sys.WaitFor(wait, func() (bool, error) {
		restored, err := netmonRules(wait, n)
		return restored == rules, err
	})
	r.record("policy-rules.restored", err == nil)
	if err != nil {
		return fmt.Errorf("policy rule restoration: %w", err)
	}
	return recover("rule-deletion")
}

func (c *netmonCapture) changedAt() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changed
}
