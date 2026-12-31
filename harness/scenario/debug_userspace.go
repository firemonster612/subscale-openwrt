// Compare the user dial through lwIP with the three host-socket diagnostics.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"subscale/harness/sys"
	"time"

	"tailscale.com/ipn"
)

func debugUserspace(r scenarioRun) error {
	nodes := r.nodes
	if err := sys.IP(r.ctx, "-n", nodes[1].netns(), "route", "add", "unreachable", "100.64.0.0/10"); err != nil {
		return err
	}
	ports, _, err := peerAPIPorts(r.ctx, r.t, nodes[0])
	if err != nil {
		return err
	}
	own, err := nodes[0].status(r.ctx)
	if err != nil {
		return err
	}
	for _, ip := range own.Self.TailscaleIPs {
		if strings.Contains(ip, ":") {
			continue
		}
		out, stderr, code, err := nodes[1].cli(r.ctx, "debug", "dial-types", "--network=tcp", ip, fmt.Sprint(ports["peerapi4"]))
		if err != nil {
			return err
		}
		if code != 0 || !strings.Contains(out, "[UserDial] connected=true") {
			return fmt.Errorf("userspace debug dial: %d %s %s", code, out, stderr)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		sort.Strings(lines)
		r.record("debug.userspace-dial", cliStreams{Stdout: strings.Join(lines, "\n"), Stderr: stderr, Exit: code})

		out, stderr, code, err = nodes[1].cli(r.ctx, "debug", "dial-types", "--network=udp", ip, "53")
		if err != nil || code != 0 || !strings.Contains(out, "[UserDial] connected=true") {
			return fmt.Errorf("userspace debug UDP dial: %d %s %s: %v", code, out, stderr, err)
		}
		lines = strings.Split(strings.TrimSpace(out), "\n")
		sort.Strings(lines)
		r.record("debug.userspace-udp-dial", cliStreams{Stdout: strings.Join(lines, "\n"), Stderr: stderr, Exit: code})
		if err := dialUDP(r.ctx, nodes[1], nodes[0], ip); err != nil {
			return fmt.Errorf("userspace LocalAPI UDP dial: %w", err)
		}
		r.record("userspace.udp-dial", "UDP relayed over LocalAPI")
	}
	if err := debugLiveEngine(r, nodes[1]); err != nil {
		return err
	}
	if err := recordLiveNotify(r, nodes[1], ipn.NotifyPeerWireGuardState, "debug.peer-session",
		func() error { return nil }, func(msg ipn.Notify) any {
			for _, state := range msg.PeerState {
				if state.PeerWireGuardState == ipn.PeerWireGuardStateEstablished &&
					!state.PeerWireGuardStateAt.IsZero() {
					return state.PeerWireGuardState
				}
			}
			return nil
		}); err != nil {
		return err
	}
	if err := debugNotify(r, nodes[1]); err != nil {
		return err
	}
	out, stderr, code, err := nodes[1].cli(r.ctx, "debug", "watch-ipn", "--initial", "--count=-1")
	if err != nil {
		return err
	}
	r.record("debug.watch-negative-count", cliStreams{Stdout: out, Stderr: stderr, Exit: code})
	return debugWatchLive(r)
}

// The user dial above establishes a WireGuard session before the watcher joins.
func debugLiveEngine(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	client := n.localAPIClient()
	defer client.transport.CloseIdleConnections()
	response, err := client.stream(ctx, "GET", "/localapi/v0/watch-ipn-bus?mask=1", nil, nil, 0)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	decoder := json.NewDecoder(response.Body)
	for {
		var notify ipn.Notify
		if err := decoder.Decode(&notify); err != nil {
			return err
		}
		if notify.Engine == nil {
			continue
		}
		engine := notify.Engine
		if engine.NumLive != 1 || engine.RBytes <= 0 || engine.WBytes <= 0 || len(engine.LivePeers) != 1 {
			return fmt.Errorf("live WireGuard stats missing data: %+v", engine)
		}
		for key, peer := range engine.LivePeers {
			if peer.NodeKey != key || peer.TxBytes != engine.WBytes || peer.RxBytes != engine.RBytes || peer.LastHandshake.IsZero() {
				return fmt.Errorf("live WireGuard peer stats disagree with the totals: %+v", engine)
			}
		}
		r.record("debug.live-wireguard", engine.NumLive)
		return nil
	}
}
