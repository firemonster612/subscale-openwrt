// Ping scenarios: each node pings the other through the CLI and the kernel, with
// the extra probes of the ping-size variants.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "ping2", nodes: 2, pingView: pingText, run: bodyRun((pingChecks{allowDERP: true, peerIPs: true, traffic: true}).run)},
		scenarioDef{name: "ping2-derp", nodes: 2, blocked: [][2]int{{0, 1}}, run: bodyRun((pingChecks{}).run)},
		scenarioDef{name: "ping-size", nodes: 2, pingView: pingText, run: bodyRun((pingChecks{allowDERP: true, large: true, edgeCases: true}).run)},
		scenarioDef{name: "ping-size-derp", nodes: 2, blocked: [][2]int{{0, 1}}, pingView: pingTextDERP, run: bodyRun((pingChecks{large: true}).run)})
}

// pingUntilDirect establishes a direct path before a recorded observation.
func pingUntilDirect(ctx context.Context, n *node, peer string) error {
	stdout, stderr, code, err := n.cli(ctx, "ping", "-c", "30", peer)
	if err == context.DeadlineExceeded && ctx.Err() == nil {
		return fail("node%d timed out waiting for a direct path to %s: %s%s", n.index, peer, stdout, stderr)
	}
	if err != nil {
		return err
	}
	if code != 0 {
		return fail("node%d no direct path to %s: %s%s", n.index, peer, stdout, stderr)
	}
	return nil
}

type pingChecks struct {
	allowDERP, large, edgeCases, peerIPs, traffic bool
}

func (p pingChecks) run(r scenarioRun) error {
	if err := withAddresses(p.probe)(r); err != nil {
		return err
	}
	return recordControl(r)
}

func (p pingChecks) probe(r scenarioRun) error {
	ctx, nodes, addresses := r.ctx, r.nodes, r.addresses
	// A CLI ping failure is recorded, not fatal, so the kernel pings below
	// still compare the data plane when only LocalAPI ping differs.
	for i, n := range nodes {
		args := []string{"ping", "-c", "1"}
		if p.allowDERP {
			// Even the reference's first pong can arrive over DERP before
			// direct discovery finishes under load. With -c 1, the default
			// until-direct then fails despite delivery. Accept either path;
			// stablePingText removes the race from the transcript too.
			args = append(args, "--until-direct=false")
		}
		if _, _, err := r.observe(n, append(args, addresses[1-i])...); err != nil {
			return err
		}
	}
	if p.large {
		if err := p.observeLargePings(r); err != nil {
			return err
		}
	}
	if p.peerIPs {
		if err := observePeerIPs(r); err != nil {
			return err
		}
	}
	for i, n := range nodes {
		pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := sys.InNetns(pingCtx, n.netns(),
			"ping", "-c", "3", "-W", "2", addresses[1-i]).Run()
		cancel()
		result := "success"
		if err != nil {
			result = "failure"
		}
		r.record(fmt.Sprintf("node%d.kernel-ping", i), result)
		if err != nil {
			return fail("node%d kernel ping: %v", i, err)
		}
	}
	if p.traffic {
		if err := observeTraffic(r); err != nil {
			return err
		}
		args := []string{"debug", "watch-ipn", "--peer-wireguard-state", "--count=1"}
		if err := recordCLI(r, nodes[0], args...); err != nil {
			return err
		}
	}
	for _, n := range nodes {
		if _, err := r.command(n, "status", "--json"); err != nil {
			return err
		}
	}
	if p.edgeCases {
		return observeStoppedPings(r)
	}
	return nil
}

// observeLargePings records oversized, TSMP and ICMP pings, plus the edge cases when enabled.
func (p pingChecks) observeLargePings(r scenarioRun) error {
	nodes, addresses := r.nodes, r.addresses
	for i, n := range nodes {
		// A successful large ping may race back over DERP while the
		// reference probes the direct path MTU. Test delivery either way.
		for _, flags := range [][]string{
			{"--size=8000", "-c", "1", "--until-direct=false"},
			{"--size=65467", "-c", "1", "--until-direct=false"},
			{"--tsmp"},
			{"--icmp"},
		} {
			args := append(append([]string{"ping"}, flags...), addresses[1-i])
			if _, _, err := r.observe(n, args...); err != nil {
				return err
			}
		}
		if p.edgeCases {
			for _, args := range [][]string{
				{"ping", "--until-direct=false", "-c", "2", addresses[1-i]},
				{"ping", "--verbose", "-c", "1", "--until-direct=false", nodes[1-i].hostname()},
				{"ping", "--size=65468", "-c", "1", addresses[1-i]},
				{"ping", "--size=1", "--tsmp", addresses[1-i]},
				{"ping", "--timeout=0", "-c", "1", addresses[1-i]},
				{"ping", "-c", "1", "192.0.2.1"},
				{"ping", "-c", "1", addresses[i]},
				{"ping", "--tsmp", fmt.Sprintf("fd7a:115c:a1e0:ab12:4843:cd96:6240:%d", 2-i)},
				{"ping", "--icmp", fmt.Sprintf("fd7a:115c:a1e0:ab12:4843:cd96:6240:%d", 2-i)},
			} {
				if _, _, err := r.observe(n, args...); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// observeStoppedPings records a disco ping from each node after `tailscale down`.
func observeStoppedPings(r scenarioRun) error {
	ctx, nodes, addresses := r.ctx, r.nodes, r.addresses
	for i, n := range nodes {
		if _, err := r.command(n, "down"); err != nil {
			return err
		}
		status, body, err := n.localAPIRequest(ctx, "POST", "/localapi/v0/ping?ip="+addresses[1-i]+"&type=disco&size=0", "")
		if err != nil {
			return err
		}
		// A stopped node's ping fails with no latency, which both write as 0.
		var result map[string]any
		d := json.NewDecoder(strings.NewReader(body))
		d.UseNumber()
		if err := d.Decode(&result); err != nil {
			return err
		}
		r.record(fmt.Sprintf("node%d.stopped-ping", i), map[string]any{"status": status, "result": result})
	}
	return nil
}

// observePeerIPs records tailscale ip of the other node, named by its IP and its name, and of
// an address no node or Service has.
func observePeerIPs(r scenarioRun) error {
	for i, n := range r.nodes {
		peer := r.nodes[1-i].hostname()
		for _, args := range [][]string{
			{"ip", r.addresses[1-i]},
			{"ip", "-6", peer},
			{"ip", "-1", peer},
			{"ip", "192.0.2.1"},
		} {
			if _, _, err := r.observe(n, args...); err != nil {
				return err
			}
		}
	}
	return nil
}
