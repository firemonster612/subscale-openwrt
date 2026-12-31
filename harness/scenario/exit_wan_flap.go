// exit-node's WAN flap: while node0 uses an exit node, its WAN goes down and
// up. Netmon rebinds magicsock and redials DERP; the new sockets must still
// carry the bypass mark, or table 52 sends them into the tunnel they carry.

package scenario

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"subscale/harness/sys"
)

// transportSocket is one TCP or UDP socket in a node's netns, which holds
// only the daemon's sockets during the exit-node scenario.
type transportSocket struct {
	kind, inode string
	marked      bool
}

// transportSockets classifies node n's sockets as control, derp (TCP to the
// bridge on another port) or udp (magicsock), skipping listeners and sockets
// the daemon already closed (inode 0).
func transportSockets(ctx context.Context, t *topology, n *node) ([]transportSocket, error) {
	u, err := url.Parse(t.url)
	if err != nil {
		return nil, err
	}
	out, err := sys.InNetns(ctx, n.netns(), "ss", "-H", "-n", "-e", "-t", "-u", "-a").Output()
	if err != nil {
		return nil, err
	}
	var sockets []transportSocket
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[1] == "LISTEN" {
			continue
		}
		s := transportSocket{marked: strings.Contains(line, "fwmark:0x80000")}
		for _, field := range f[6:] {
			if inode, ok := strings.CutPrefix(field, "ino:"); ok {
				s.inode = inode
			}
		}
		switch {
		case s.inode == "" || s.inode == "0":
			continue
		case f[0] == "udp":
			s.kind = "udp"
		case f[5] == bridgeIP+":"+u.Port():
			s.kind = "control"
		case strings.HasPrefix(f[5], bridgeIP+":"):
			s.kind = "derp"
		default:
			continue
		}
		sockets = append(sockets, s)
	}
	return sockets, nil
}

// bypassSummary reports, per kind, whether node n holds such sockets and all
// are marked, and the inodes of each kind.
func bypassSummary(sockets []transportSocket) (map[string]bool, map[string][]string) {
	inodes := make(map[string][]string)
	unmarked := make(map[string]bool)
	for _, s := range sockets {
		inodes[s.kind] = append(inodes[s.kind], s.inode)
		unmarked[s.kind] = unmarked[s.kind] || !s.marked
	}
	marked := make(map[string]bool)
	for _, kind := range []string{"control", "derp", "udp"} {
		marked[kind] = len(inodes[kind]) > 0 && !unmarked[kind]
	}
	return marked, inodes
}

// exitNodeWANFlap flaps a's WAN, restores its default route as DHCP would,
// and waits for the exit node to carry traffic again, for netmon to replace
// the DERP and magicsock sockets, and for a control connection. It records
// which were replaced and whether the control, DERP and magicsock sockets
// bypass the tunnel before and after. The reference also redials control,
// because it pauses its control client while every link is down; ours does
// not pause yet.
func exitNodeWANFlap(r scenarioRun, a *node) error {
	sockets, err := transportSockets(r.ctx, r.t, a)
	if err != nil {
		return err
	}
	before, oldInodes := bypassSummary(sockets)
	r.record("node0.bypass-before-flap", before)
	if err := sys.IP(r.ctx, "-n", a.netns(), "link", "set", "eth0", "down"); err != nil {
		return err
	}
	// Let netmon observe the down state, rather than coalescing the whole flap.
	select {
	case <-r.ctx.Done():
		return r.ctx.Err()
	case <-time.After(1500 * time.Millisecond):
	}
	for _, args := range [][]string{{"link", "set", "eth0", "up"},
		{"route", "replace", "default", "via", bridgeIP, "dev", "eth0"}} {
		if err := sys.IP(r.ctx, append([]string{"-n", a.netns()}, args...)...); err != nil {
			return err
		}
	}
	waitCtx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	err = sys.WaitFor(waitCtx, func() (bool, error) {
		probe, stop := context.WithTimeout(waitCtx, time.Second)
		defer stop()
		return sys.InNetns(probe, a.netns(), "ping", "-c", "1", "-W", "1", internetIP).Run() == nil, nil
	})
	r.record("node0.kernel-ping-internet-after-flap", err == nil)
	if err != nil {
		return fail("node0 never reached the internet through its exit node after the WAN flap: %v", err)
	}
	// Traffic resumes over the old WireGuard session before the rebind and
	// DERP redial, which follow the debounced change.
	replaced := make(map[string]bool)
	var after map[string]bool
	settleCtx, stop := context.WithTimeout(r.ctx, 15*time.Second)
	defer stop()
	err = sys.WaitFor(settleCtx, func() (bool, error) {
		sockets, err := transportSockets(settleCtx, r.t, a)
		if err != nil {
			return false, err
		}
		var newInodes map[string][]string
		after, newInodes = bypassSummary(sockets)
		done := len(newInodes["control"]) > 0
		for _, kind := range []string{"derp", "udp"} {
			replaced[kind] = len(newInodes[kind]) > 0
			for _, inode := range newInodes[kind] {
				replaced[kind] = replaced[kind] && !slices.Contains(oldInodes[kind], inode)
			}
			done = done && replaced[kind]
		}
		return done, nil
	})
	// A timeout leaves the unreplaced kinds false in the transcript.
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	r.record("node0.replaced-by-flap", replaced)
	r.record("node0.bypass-after-flap", after)
	return nil
}
