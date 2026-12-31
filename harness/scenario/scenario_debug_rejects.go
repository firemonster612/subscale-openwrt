// Compare connection-rejection aggregation and its LocalAPI and c2n views.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"subscale/harness/sys"
	"time"

	"tailscale.com/net/connreject"
	"tailscale.com/tailcfg"
)

const rejectsPath = "/localapi/v0/debug-rejects"

func init() {
	register(scenarioDef{name: "debug-rejects", nodes: 2, setup: func(r *scenarioRun) error {
		r.nodeEnv = append(r.nodeEnv, "TZ=Etc/GMT-3")
		return nil
	}, run: bodyRun(withAddresses(debugRejects))})
}

func debugRejects(r scenarioRun) error {
	client, server := r.nodes[1], r.nodes[0]
	key, err := client.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	omitted, err := client.omits("connreject")
	if err != nil {
		return err
	}
	method := "POST"
	if omitted {
		method = "GET"
	}
	status, body, err := client.localAPIRequest(r.ctx, method, rejectsPath, "")
	if err != nil {
		return err
	}
	r.record("rejects.method", localAPIStatus{Method: method, Status: status, Body: body})
	if omitted {
		return nil
	}
	before, err := readRejects(r.ctx, client)
	if err != nil {
		return err
	}
	if before.Enabled {
		return fail("connreject enabled before control set the capability")
	}
	r.record("rejects.disabled", before)
	r.t.control.SetNodeCapMap(key, tailcfg.NodeCapMap{"debug-conn-reject": nil})
	if _, err := waitRejects(r.ctx, client, func(s connreject.DebugRejectsResponse) bool { return s.Enabled }); err != nil {
		return err
	}
	if err := rejectAttempts(r, client, server); err != nil {
		return err
	}
	result, err := waitRejects(r.ctx, client, func(s connreject.DebugRejectsResponse) bool {
		return len(s.Incoming) >= 1 && len(s.Outgoing) >= 2
	})
	if err != nil {
		return err
	}
	result, err = normalizeRejects(result)
	if err != nil {
		return err
	}
	r.record("rejects.localapi", result)
	if err := rejectTimeoutBatch(r, client, server); err != nil {
		return err
	}
	history, err := rejectHistory(r, client)
	if err != nil {
		return err
	}
	c2n, err := c2nSend(r.ctx, r.t, key, c2nCase{method: "GET", target: "/debug/rejects"})
	if err != nil {
		return err
	}
	var snapshot connreject.DebugRejectsResponse
	if err := json.Unmarshal([]byte(c2n["body"].(string)), &snapshot); err != nil {
		return fmt.Errorf("c2n rejects: %v: %w", c2n, err)
	}
	if !slices.EqualFunc(history.Outgoing, snapshot.Outgoing, func(a, b connreject.Event) bool {
		if !a.First.Equal(b.First) || !a.Last.Equal(b.Last) {
			return false
		}
		a.First, a.Last = b.First, b.Last
		return a == b
	}) {
		return fail("c2n had %d outgoing reject entries, LocalAPI had %d",
			len(snapshot.Outgoing), len(history.Outgoing))
	}
	c2n["body"] = len(snapshot.Outgoing)
	r.record("rejects.c2n", c2n)
	return nil
}

func readRejects(ctx context.Context, node *node) (connreject.DebugRejectsResponse, error) {
	var snapshot connreject.DebugRejectsResponse
	status, body, err := node.localAPIRequest(ctx, "GET", rejectsPath, "")
	if err != nil {
		return snapshot, err
	}
	if status != 200 {
		return snapshot, fmt.Errorf("debug-rejects: %d %s", status, body)
	}
	err = json.Unmarshal([]byte(body), &snapshot)
	return snapshot, err
}

func waitRejects(ctx context.Context, n *node, ready func(connreject.DebugRejectsResponse) bool) (connreject.DebugRejectsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	var snapshot connreject.DebugRejectsResponse
	err := sys.WaitForDelay(ctx, func() (bool, error) {
		var err error
		snapshot, err = readRejects(ctx, n)
		return ready(snapshot), err
	}, 100*time.Millisecond)
	if err != nil {
		err = fmt.Errorf("wait for debug-rejects, last snapshot %+v: %w", snapshot, err)
	}
	return snapshot, err
}

func rejectAttempts(r scenarioRun, client, server *node) error {
	for _, dst := range []*node{client, server} {
		if _, err := dst.patchPrefs(r.ctx, `{"ShieldsUp":true,"ShieldsUpSet":true}`); err != nil {
			return err
		}
		for range 2 {
			if err := rejectedSYN(r, r.nodes[1-dst.index], dst, "18081"); err != nil {
				return err
			}
		}
		if _, err := dst.patchPrefs(r.ctx, `{"ShieldsUp":false,"ShieldsUpSet":true}`); err != nil {
			return err
		}
	}
	if out, err := sys.InNetns(r.ctx, server.netns(), "iptables", "-w", "-I", "INPUT", "-i", server.tun,
		"-p", "tcp", "--dport", "18082", "-j", "DROP").CombinedOutput(); err != nil {
		return fmt.Errorf("drop TCP for timeout: %s %w", out, err)
	}
	return rejectedSYN(r, client, server, "18082")
}

func rejectTimeoutBatch(r scenarioRun, client, server *node) error {
	if err := rejectedSYN(r, client, server, "18082"); err != nil {
		return err
	}
	if _, err := waitRejects(r.ctx, client, func(s connreject.DebugRejectsResponse) bool {
		return len(s.Outgoing) == 2 && s.Outgoing[1].Count == 2
	}); err != nil {
		return err
	}
	for _, subnet := range []string{"185.125.187.0/24", "185.125.189.0/24", "198.18.0.0/23"} {
		if out, err := sys.InNetns(r.ctx, client.netns(), "ip", "route", "replace", subnet,
			"dev", client.tun, "src", r.addresses[client.index]).CombinedOutput(); err != nil {
			return fmt.Errorf("route test probes into TUN: %s %w", out, err)
		}
	}
	if err := rejectedBatch(r, client, `
dial("185.125.189.1", 80)
for _ in range(140):
    dial(sys.argv[1], 18082)
time.sleep(0.1)
dial("185.125.187.1", 80)
`, r.addresses[server.index]); err != nil {
		return err
	}
	result, err := waitRejects(r.ctx, client, func(s connreject.DebugRejectsResponse) bool {
		return slices.ContainsFunc(s.Outgoing, func(e connreject.Event) bool {
			return e.Dst.Addr().String() == "185.125.187.1"
		})
	})
	if err != nil {
		return err
	}
	for _, e := range result.Outgoing {
		if e.Dst.Addr().String() == "185.125.189.1" {
			return fail("tracked a Canonical connectivity probe")
		}
		if e.Dst.Port() == 18082 && e.Count != 142 {
			return fail("expected 142 TCP timeouts, got %d", e.Count)
		}
	}
	r.record("rejects.timeouts", 142)
	return nil
}

func rejectHistory(r scenarioRun, client *node) (connreject.DebugRejectsResponse, error) {
	if err := rejectedBatch(r, client, `
dial("198.18.0.1", 80)
time.sleep(0.1)
for i in range(2, 258):
    dial("198.18.%d.%d" % (i >> 8, i & 255), 80)
`); err != nil {
		return connreject.DebugRejectsResponse{}, err
	}
	snapshot, err := waitRejects(r.ctx, client, func(s connreject.DebugRejectsResponse) bool {
		if len(s.Outgoing) != 256 {
			return false
		}
		for _, e := range s.Outgoing {
			a := e.Dst.Addr()
			if !netip.MustParsePrefix("198.18.0.0/23").Contains(a) || a.String() == "198.18.0.1" {
				return false
			}
		}
		return true
	})
	if err == nil {
		r.record("rejects.history", len(snapshot.Outgoing))
	}
	return snapshot, err
}

func rejectedBatch(r scenarioRun, node *node, body string, args ...string) error {
	const dial = `import socket, sys, time
def dial(addr, port):
    with socket.socket() as s:
        s.setblocking(False)
        s.connect_ex((addr, port))
`
	if out, err := sys.InNetns(r.ctx, node.netns(), append([]string{"python3", "-c", dial + body}, args...)...).CombinedOutput(); err != nil {
		return fmt.Errorf("emit TCP SYN batch: %s %w", out, err)
	}
	return nil
}

func rejectedSYN(r scenarioRun, src, dst *node, port string) error {
	// Close the socket before the first kernel retransmit, so Count compares exactly.
	const dial = `import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.2)
except TimeoutError:
    sys.exit(0)
sys.exit(1)`
	if out, err := sys.InNetns(r.ctx, src.netns(), "python3", "-c", dial, r.addresses[dst.index], port).CombinedOutput(); err != nil {
		return fmt.Errorf("node%d rejected SYN to node%d:%s: %s %w", src.index, dst.index, port, out, err)
	}
	return nil
}

func normalizeRejects(s connreject.DebugRejectsResponse) (connreject.DebugRejectsResponse, error) {
	for _, events := range [][]connreject.Event{s.Incoming, s.Outgoing} {
		for i, event := range events {
			_, firstOffset := event.First.Zone()
			_, lastOffset := event.Last.Zone()
			if event.First.IsZero() || event.Last.Before(event.First) || event.Src.Port() == 0 ||
				firstOffset != 3*3600 || lastOffset != 3*3600 {
				return s, fmt.Errorf("bad reject timestamp or source: %+v", event)
			}
			events[i].First, events[i].Last = time.Time{}, time.Time{}
			events[i].Src = netip.AddrPortFrom(event.Src.Addr(), 0)
		}
	}
	return s, nil
}
