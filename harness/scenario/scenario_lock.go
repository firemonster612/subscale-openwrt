// Tailnet lock peer filtering: control locks the tailnet with node0 and node1 signed and
// node2 not. Signed nodes drop node2; node2 keeps them and reports it is locked out. node0
// then restarts with the other implementation's daemon on the same state directory, control
// trusts another key so every node syncs the new AUM, and node2 is signed and rejoins.
// Then node0 compacts its store twice, swapping daemons after each (lock_compaction.go).
// Finally node0, signed again with its own lock key as rotation key, replaces its node key:
// control asks it to re-sign, and both peers keep it without anyone signing the new key.

package scenario

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "lock-filter", nodes: 3, matrix: matrixSubsets, run: bodyRun(lockFilter)})
}

// lockView is what tailnet lock changes on a node: the peers it keeps and its lock health.
type lockView struct {
	Peers  []string
	Health []string
}

func lockViews(ctx context.Context, nodes []*node) ([]lockView, error) {
	views := make([]lockView, len(nodes))
	for i, n := range nodes {
		stdout, _, code, err := n.cli(ctx, "status", "--json")
		if err != nil || code != 0 {
			return nil, fmt.Errorf("node%d status: exit %d, %v", i, code, err)
		}
		s, err := decodeStatus(stdout)
		if err != nil {
			return nil, err
		}
		views[i] = lockView{Peers: []string{}, Health: []string{}}
		for _, p := range s.Peer {
			views[i].Peers = append(views[i].Peers, p.HostName)
		}
		for _, h := range s.Health {
			if strings.Contains(h, "locked out") || strings.Contains(h, "Tailnet Lock") {
				views[i].Health = append(views[i].Health, h)
			}
		}
		sort.Strings(views[i].Peers)
		sort.Strings(views[i].Health)
	}
	return views, nil
}

// awaitLock waits until each node keeps want[i] peers. Daemons built without tailnet lock
// filter no peer, so there it waits until every node sees all the others, and for a stage
// where a peer is really gone it records what there is after eight seconds.
func awaitLock(ctx context.Context, r scenarioRun, stage string, want []int) error {
	return awaitLockOn(ctx, r, r.nodes, stage, want)
}

// awaitLockOn is awaitLock for some of the nodes, recorded by their index.
func awaitLockOn(ctx context.Context, r scenarioRun, nodes []*node, stage string, want []int) error {
	var views []lockView
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	omitted, err := allLockOmitted(ctx, nodes)
	if err != nil {
		return err
	}
	started := time.Now()
	err = sys.WaitFor(ctx, func() (bool, error) {
		var err error
		if views, err = lockViews(ctx, nodes); err != nil {
			return false, err
		}
		for i, v := range views {
			expected := want[i]
			if omitted {
				expected = len(r.nodes) - 1
			}
			if len(v.Peers) != expected {
				return omitted && time.Since(started) > 8*time.Second, nil
			}
		}
		return true, nil
	})
	if err != nil {
		return fail("lock %s: %v (last %+v)", stage, err, views)
	}
	for i, v := range views {
		r.record(fmt.Sprintf("%s.node%d", stage, nodes[i].index), v)
	}
	return nil
}

// lockDir opens a node's tailnet lock state with the reference's tka.FS.
func lockDir(n *node, head tka.AUMHash) string {
	dirs, _ := filepath.Glob(filepath.Join(n.dir, "tka-profiles", "*"))
	result := "none"
	for _, dir := range dirs {
		chonk, err := tka.ChonkDir(dir)
		if err != nil {
			return fmt.Sprintf("unreadable: %v", err)
		}
		a, err := tka.Open(chonk)
		if err != nil {
			return fmt.Sprintf("unreadable: %v", err)
		}
		result = "opens at another head"
		if a.Head() == head {
			result = "opens at control's head"
		}
	}
	return result
}

// lockDirs waits briefly for every node's stored head to reach control's, then records it.
func lockDirs(r scenarioRun, stage string, head tka.AUMHash) {
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	_ = sys.WaitFor(ctx, func() (bool, error) {
		for _, n := range r.nodes {
			if got := lockDir(n, head); got != "none" && got != "opens at control's head" {
				return false, nil
			}
		}
		return true, nil
	})
	for _, n := range r.nodes {
		r.record(fmt.Sprintf("%s.node%d.dir", stage, n.index), lockDir(n, head))
	}
}

func lockFilter(r scenarioRun) error {
	keys := make([]key.NodePublic, len(r.nodes))
	for i, n := range r.nodes {
		var err error
		keys[i], err = n.nodeKey(r.ctx)
		if err != nil {
			return err
		}
	}
	head, err := r.t.control.LockTailnet(keys[0], keys[1])
	if err != nil {
		return err
	}
	if err := awaitLock(r.ctx, r, "locked", []int{1, 1, 2}); err != nil {
		return err
	}
	lockDirs(r, "locked", head)

	n := r.nodes[0]
	if err := lockBugreport(r, n); err != nil {
		return err
	}
	if err := n.restart(r.ctx, n.impl.otherDaemon()); err != nil {
		return err
	}
	if err := awaitLock(r.ctx, r, "restarted", []int{1, 1, 2}); err != nil {
		return err
	}
	if head, err = r.t.control.AddLockKey(); err != nil {
		return err
	}
	lockDirs(r, "rekeyed", head)
	if err := awaitLock(r.ctx, r, "rekeyed", []int{1, 1, 2}); err != nil {
		return err
	}

	if err := r.t.control.SignNode(keys[2]); err != nil {
		return err
	}
	if err := awaitLock(r.ctx, r, "signed", []int{2, 2, 2}); err != nil {
		return err
	}
	for round := 1; round <= 2; round++ {
		if err := lockCompactRound(r, round); err != nil {
			return err
		}
	}
	return lockRotate(r, keys[0])
}

func lockBugreport(r scenarioRun, n *node) error {
	status, err := n.readLockStatus(r.ctx)
	if err != nil || status.omitted() {
		return err
	}
	var want ipnstate.TailnetLockStatus
	if err := json.Unmarshal([]byte(status.body), &want); err != nil {
		return err
	}
	if !want.Enabled || want.NodeKeySignature == nil {
		return fmt.Errorf("expected active Tailnet Lock with a node signature")
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	logs, _, stop, err := rawListener(ctx, n)
	if err != nil {
		return err
	}
	defer stop()
	if _, stderr, code, err := n.cli(ctx, "bugreport"); err != nil || code != 0 {
		return fmt.Errorf("bugreport: %d %s: %v", code, stderr, err)
	}
	const record = "UserBugReportTailnetLockStatus"
	if !logs.waitFor(ctx, record) || !logs.waitFor(ctx, "user bugreport tailnet lock signature:") {
		return fmt.Errorf("missing Tailnet Lock bugreport entries")
	}
	for _, line := range logs.snapshot() {
		var entry map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		if got := entry[record]; got != nil {
			var reported ipnstate.TailnetLockStatus
			if err := json.Unmarshal(got, &reported); err != nil || !reflect.DeepEqual(want, reported) {
				return fmt.Errorf("bugreport logged a different Tailnet Lock status: %v", err)
			}
		}
		var message string
		_ = json.Unmarshal(entry["text"], &message)
		if text, ok := strings.CutPrefix(message, "user bugreport tailnet lock signature: "); ok &&
			strings.TrimSpace(text) != want.NodeKeySignature.String() {
			return fmt.Errorf("bugreport logged a different Tailnet Lock signature")
		}
	}
	r.record("locked.bugreport", "status and signature")
	return nil
}

// lockRotate has node0 rotate its node key with up --force-reauth once its signature names
// its own lock key as rotation key, then waits for each peer to show the new key.
func lockRotate(r scenarioRun, old key.NodePublic) error {
	n := r.nodes[0]
	status, err := n.readLockStatus(r.ctx)
	if err == nil && status.omitted() {
		r.record("rotate", "built without tailnet lock")
		return nil
	}
	var st struct{ PublicKey string }
	if err == nil {
		err = json.Unmarshal([]byte(status.body), &st)
	}
	_, public, _ := strings.Cut(st.PublicKey, ":") // nlpub:<hex>
	lock, decodeErr := hex.DecodeString(public)
	if err != nil || decodeErr != nil {
		return fail("node0 lock key: %v %v", err, decodeErr)
	}
	if err := r.t.control.SignNode(old, lock...); err != nil {
		return err
	}
	stdout, stderr, code, err := n.cli(r.ctx, loginArgs([]string{"up", "--force-reauth"}, r.t.url, loginOptions{
		hostname: n.hostname(), netfilter: "off", timeout: 20 * time.Second,
	})...)
	r.record("rotate.cli", cliStreams{Exit: code, Stdout: strings.TrimSpace(stdout),
		Stderr: strings.TrimSpace(stderr)})
	if err != nil || code != 0 {
		return fail("node0 up --force-reauth: exit %d, %v", code, err)
	}
	self, err := n.status(r.ctx)
	if err != nil || self.Self == nil || self.Self.PublicKey == old.String() {
		return fail("node0 kept its node key: %v", err)
	}
	for _, peer := range r.nodes[1:] {
		ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
		err := sys.WaitFor(ctx, func() (bool, error) {
			st, err := peer.status(ctx)
			return err == nil && st.Peer[self.Self.PublicKey] != nil, nil
		})
		cancel()
		verdict := "keeps node0's new key"
		if err != nil {
			verdict = "drops node0's new key"
		}
		r.record(fmt.Sprintf("rotated.node%d.peer0", peer.index), verdict)
	}
	return awaitLock(r.ctx, r, "rotated", []int{2, 2, 2})
}
