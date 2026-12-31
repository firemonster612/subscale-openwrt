// Compare jailed-peer initiation and return traffic through real TUNs.

package scenario

import (
	"context"
	_ "embed"
	"fmt"
	"time"

	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "jailed-peer", nodes: 2, run: bodyRun(withAddresses(jailedPeer))})
}

//go:embed scripts/jailed_echo_server.py
var jailedEchoServer string

//go:embed scripts/jailed_echo_client.py
var jailedEchoClient string

func jailedPeer(r scenarioRun) error {
	nodes := r.nodes
	addresses := r.addresses
	var keys [2]key.NodePublic
	for i, n := range nodes {
		var err error
		keys[i], err = n.nodeKey(r.ctx)
		if err != nil {
			return err
		}
		server := sys.InNetns(r.ctx, n.netns(), "python3", "-c", jailedEchoServer)
		if err := server.Start(); err != nil {
			return err
		}
		defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
		ready, cancel := context.WithTimeout(r.ctx, 5*time.Second)
		err = sys.WaitFor(ready, func() (bool, error) {
			return sys.InNetns(ready, n.netns(), "python3", "-c", jailedEchoClient, "127.0.0.1", "udp").Run() == nil, nil
		})
		cancel()
		if err != nil {
			return fmt.Errorf("node%d echo server: %w", i, err)
		}
	}
	for _, jailed := range []bool{false, true, false} {
		r.t.control.SetJailed(keys[0], keys[1], jailed)
		wait, cancel := context.WithTimeout(r.ctx, 15*time.Second)
		err := sys.WaitFor(wait, func() (bool, error) {
			ok := sys.InNetns(wait, nodes[1].netns(), "ping", "-c", "1", "-W", "1", addresses[0]).Run() == nil
			return ok != jailed, nil
		})
		cancel()
		if err != nil {
			return fmt.Errorf("waiting for jailed=%t: %w", jailed, err)
		}
		for _, i := range []int{1, 0} {
			for _, proto := range []string{"tcp", "udp", "icmp"} {
				args := []string{"python3", "-c", jailedEchoClient, addresses[1-i], proto}
				if proto == "icmp" {
					args = []string{"ping", "-c", "1", "-W", "2", addresses[1-i]}
				}
				ok := sys.InNetns(r.ctx, nodes[i].netns(), args...).Run() == nil
				r.record(fmt.Sprintf("jailed=%t.node%d.%s", jailed, i, proto), ok)
				if ok != (!jailed || i == 0) {
					return fail("jailed=%t node%d %s success=%t", jailed, i, proto, ok)
				}
			}
		}
	}
	return nil
}
