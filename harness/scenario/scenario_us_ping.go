// Compare userspace ICMP, TSMP, discovery and control metadata.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "us-ping", nodes: 2, userspace: []int{1}, pingView: pingText, run: bodyRun(userspacePing)},
		scenarioDef{name: "us-ping-reverse", nodes: 2, userspace: []int{0}, pingView: pingText, run: bodyRun(userspacePing)},
		scenarioDef{name: "us-ping-both", nodes: 2, userspace: []int{0, 1}, pingView: pingText, run: bodyRun(userspacePing)})
}

func userspacePing(r scenarioRun) error {
	nodes := r.nodes
	for _, n := range nodes {
		peer, err := nodes[1-n.index].status(r.ctx)
		if err != nil {
			return err
		}
		for _, ip := range peer.Self.TailscaleIPs {
			for _, protocol := range []string{"disco", "tsmp", "icmp"} {
				args := []string{"ping", "--c=1", "--timeout=3s", "--until-direct=false"}
				if protocol != "disco" {
					args = append(args, "--"+protocol)
				}
				raw, code, err := r.observe(n, append(args, ip)...)
				if err != nil {
					return err
				}
				if code != 0 || !strings.Contains(raw, "pong from") {
					return fail("node%d %s to %s: exit %d: %s", n.index, protocol, ip, code, raw)
				}
			}
			if !n.userspace {
				output, err := sys.InNetns(r.ctx, n.netns(), "ping", "-c", "1", "-W", "2", ip).CombinedOutput()
				if err != nil {
					return fail("node%d kernel echo to %s: %v: %s", n.index, ip, err, output)
				}
				r.record(fmt.Sprintf("node%d.kernel-ping.%s", n.index, ip), "success")
			}
		}
		if n.userspace {
			if sys.IP(r.ctx, "-n", n.netns(), "link", "show", "dev", "ts0") == nil {
				return fail("node%d userspace mode created a TUN", n.index)
			}
			r.record(fmt.Sprintf("node%d.tun", n.index), "absent")
			body, err := n.localAPI(r.ctx, "/localapi/v0/check-ip-forwarding")
			if err != nil {
				return err
			}
			var result struct{ Warning string }
			if err := json.Unmarshal([]byte(body), &result); err != nil {
				return err
			}
			if result.Warning != "" {
				return fail("userspace forwarding warning: %s", result.Warning)
			}
			r.record(fmt.Sprintf("node%d.forwarding-warning", n.index), result.Warning)
		}
	}
	if err := userspaceShields(r.ctx, nodes, r.observe); err != nil {
		return err
	}
	observations := r.t.controlObservations()
	for _, n := range nodes {
		name := n.hostname()
		if peer, ok := r.t.controlNode(n); ok {
			hi := peer.Hostinfo.AsStruct()
			r.record(name+".userspace", map[string]any{"Userspace": hi.Userspace, "UserspaceRouter": hi.UserspaceRouter})
		}
		r.record(name+".control", observations[name])
	}
	return nil
}

func userspaceShields(ctx context.Context, nodes []*node, observe func(*node, ...string) (string, int, error)) error {
	for _, target := range nodes {
		if !target.userspace {
			continue
		}
		peer := nodes[1-target.index]
		own, err := target.status(ctx)
		if err != nil {
			return err
		}
		for _, shields := range []bool{true, false} {
			if _, err := target.patchPrefs(ctx,
				fmt.Sprintf(`{"ShieldsUpSet":true,"ShieldsUp":%t}`, shields)); err != nil {
				return fail("userspace shields patch: %v", err)
			}
			// Prefs acknowledge before the peer's filter update is applied.
			// Poll privately, then retain the same final CLI observation.
			if err := sys.WaitFor(ctx, func() (bool, error) {
				_, _, code, err := peer.cli(ctx, "ping", "--icmp", "--c=1", "--timeout=1s", own.Self.TailscaleIPs[0])
				return (code == 0) != shields, err
			}); err != nil {
				return err
			}
			raw, code, err := observe(peer, "ping", "--icmp", "--c=1", "--timeout=1s", own.Self.TailscaleIPs[0])
			if err != nil {
				return err
			}
			if (code == 0) == shields {
				return fail("userspace shields=%t: exit %d %s", shields, code, raw)
			}
		}
	}
	return nil
}
