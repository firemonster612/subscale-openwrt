// lock-cli's write rows: the commands that change tailnet lock, refused while it is off,
// then node0 initializes it, node1 signs node2 with a rotation key, node0 adds node2's key,
// node2 signs node1, node0 removes node2's key re-signing node1, then removes node1's key
// without re-signing so node2 is locked out. Node2 disables lock locally, then receives
// a netmap and restarts. It also restarts directly after a second local disable.

package scenario

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

// lockWritePaths are the write commands' LocalAPI routes; localapi-head checks them with
// the other routes.
var lockWritePaths = []string{"tka/init", "tka/sign", "tka/modify", "tka/affected-sigs", "tka/disable", "tka/force-local-disable"}

// lockIDs are each node's node key (nodekey:) and tailnet lock key (tlpub:).
type lockIDs struct{ node, lock []string }

func lockIdentities(r scenarioRun) (lockIDs, error) {
	var ids lockIDs
	for _, n := range r.nodes {
		s, err := n.status(r.ctx)
		if err != nil {
			return ids, err
		}
		lock := "tlpub:" + strings.Repeat("0", 64) // a build without tailnet lock has none
		status, err := n.readLockStatus(r.ctx)
		var st struct{ PublicKey string }
		if err == nil && status.code == 200 && json.Unmarshal([]byte(status.body), &st) == nil {
			lock = "tlpub:" + strings.TrimPrefix(st.PublicKey, "nlpub:")
		}
		if err != nil {
			return ids, err
		}
		ids.node = append(ids.node, s.Self.PublicKey)
		ids.lock = append(ids.lock, lock)
	}
	return ids, nil
}

func randomKey(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// lockStatusOf waits until done accepts n's tka/status, or the build has no tailnet lock.
func lockStatusOf(ctx context.Context, n *node, what string, done func(st lockStatusJSON) bool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		status, err := n.readLockStatus(ctx)
		var st lockStatusJSON
		if err != nil || status.omitted() {
			return status.omitted(), err
		}
		return status.code == 200 && json.Unmarshal([]byte(status.body), &st) == nil && done(st), nil
	})
	if err != nil {
		return fail("node%d %s: %v", n.index, what, err)
	}
	return nil
}

type lockStatusJSON struct {
	Enabled          bool
	NodeKeySignature struct{ KeyID, WrappingPubkey []byte }
}

// signedBy reports whether a status's own signature is by the tlpub key.
func signedBy(lock string) func(lockStatusJSON) bool {
	want, _ := hex.DecodeString(strings.TrimPrefix(lock, "tlpub:"))
	return func(st lockStatusJSON) bool { return string(st.NodeKeySignature.KeyID) == string(want) }
}

// lockAllowed waits until n may initialize tailnet lock: tka/init with no keys gets past the
// capability check (403) to tka.Create's refusal, without any control RPC.
func lockAllowed(ctx context.Context, n *node) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		status, _, err := n.localAPIRequest(ctx, "POST", "/localapi/v0/tka/init", "{}")
		return err == nil && status != 403, nil
	})
}

// lockAPI records LocalAPI requests to the write routes with their bodies.
func (l *lockNormalizer) lockAPI(r scenarioRun, n *node, reqs [][3]string) error {
	for _, req := range reqs {
		status, body, err := n.localAPIRequest(r.ctx, req[0], "/localapi/v0/"+req[1], req[2])
		if err != nil {
			return err
		}
		r.record(fmt.Sprintf("node%d.localapi", n.index), map[string]any{
			"request": req[0] + " " + req[1], "body": l.text(req[2]), "status": status, "reply": l.text(body),
		})
	}
	return nil
}

// lockRefused runs every write command, and their LocalAPI routes, while lock is off.
func lockRefused(r scenarioRun, l *lockNormalizer, ids lockIDs) error {
	node0 := r.nodes[0]
	for _, args := range [][]string{
		{"lock", "sign", ids.node[1]}, {"lock", "sign"}, {"lock", "sign", "nodekey:zz"},
		{"lock", "sign", ids.node[1], "tlpub:12"}, {"lock", "sign", "a", "b", "c"},
		{"lock", "add"}, {"lock", "add", ids.lock[1]}, {"lock", "add", ids.lock[1] + "?x"},
		{"lock", "remove", ids.lock[1]}, {"lock", "remove", "nlpub:12"}, {"lock", "local-disable"},
		{"lock", "init", ids.lock[1]}, {"lock", "init", "tlpub:zz"},
		{"lock", "init", "disablement:zz", ids.lock[0]}, {"lock", "init", "disablement:abc", ids.lock[0]},
		{"lock", "init", "--confirm", "--gen-disablements", "0", ids.lock[0]},
	} {
		if err := l.observe(r, node0, args...); err != nil {
			return err
		}
	}
	long := base64.StdEncoding.EncodeToString(make([]byte, 1600))
	return l.lockAPI(r, node0, [][3]string{
		{"GET", "tka/init", ""}, {"POST", "tka/init", "{"}, {"POST", "tka/init", "[]"},
		{"POST", "tka/sign", "nope"}, {"POST", "tka/sign", `{"NodeKey":"` + ids.node[1] + `"}`},
		{"PUT", "tka/modify", ""}, {"POST", "tka/modify", `{"AddKeys":[]}`},
		{"GET", "tka/affected-sigs", ""}, {"POST", "tka/affected-sigs", "x"},
		{"POST", "tka/affected-sigs", long},
		{"GET", "tka/force-local-disable", ""}, {"POST", "tka/force-local-disable", ""},
		{"POST", "tka/force-local-disable", "[]"}, {"POST", "tka/force-local-disable", "{}"},
	})
}

// lockInit has node0 initialize tailnet lock trusting its own key and node1's, after the
// refusal without the capability and the confirmation prompt.
func lockInit(r scenarioRun, l *lockNormalizer, ids lockIDs) error {
	node0 := r.nodes[0]
	keys := []string{ids.lock[0], ids.lock[1] + "?2"}
	confirm := append([]string{"lock", "init", "--confirm"}, keys...)
	if err := l.observe(r, node0, confirm...); err != nil { // no tailnet-lock capability
		return err
	}
	r.t.control.EnableTailnetLock()
	if err := lockAllowed(r.ctx, node0); err != nil {
		return fail("tailnet-lock capability: %v", err)
	}
	flags := []string{"--gen-disablements", "2", "--gen-disablement-for-support"}
	if err := l.observe(r, node0, append(append([]string{"lock", "init"}, flags...), keys...)...); err != nil {
		return err
	}
	if err := l.observe(r, node0, append(append(confirm[:3:3], flags...), keys...)...); err != nil {
		return err
	}
	if _, err := l.syncHead(r); err != nil {
		return err
	}
	if err := l.stage(r, "initialized"); err != nil {
		return err
	}
	return l.observe(r, r.nodes[1], "lock", "init", "--confirm", ids.lock[1])
}

// lockSignAdd: node2 cannot sign or add until node0 trusts its key; node1 signs node2 with
// node2's key as the rotation key, and node2, once trusted, signs node1.
func lockSignAdd(r scenarioRun, l *lockNormalizer, ids lockIDs) error {
	node0, node1, node2 := r.nodes[0], r.nodes[1], r.nodes[2]
	for _, step := range []struct {
		n    *node
		args []string
	}{{node2, []string{"lock", "sign", ids.node[1]}}, {node2, []string{"lock", "add", ids.lock[2]}},
		{node1, []string{"lock", "sign", randomKey("nodekey:")}},
		{node1, []string{"lock", "sign", ids.node[2], ids.lock[2]}}} {
		if err := l.observe(r, step.n, step.args...); err != nil {
			return err
		}
	}
	wrapped := func(st lockStatusJSON) bool { return len(st.NodeKeySignature.WrappingPubkey) > 0 }
	if err := lockStatusOf(r.ctx, node2, "rotation key in its signature", wrapped); err != nil {
		return err
	}
	if err := l.observe(r, node0, "lock", "add", ids.lock[2]); err != nil {
		return err
	}
	if _, err := l.syncHead(r); err != nil {
		return err
	}
	if err := l.observe(r, node0, "lock", "add", ids.lock[2]); err != nil { // already trusted
		return err
	}
	if err := l.observe(r, node2, "lock", "sign", ids.node[1]); err != nil {
		return err
	}
	if err := lockStatusOf(r.ctx, node1, "signed by node2", signedBy(ids.lock[2])); err != nil {
		return err
	}
	return l.observe(r, node2, "lock", "status")
}

// lockRemove: node0 removes node2's key re-signing node1, then node1's key without
// re-signing, which locks node2 out.
func lockRemove(r scenarioRun, l *lockNormalizer, ids lockIDs) error {
	node0 := r.nodes[0]
	for _, args := range [][]string{{"lock", "remove", ids.lock[0]}, {"lock", "remove", randomKey("tlpub:")},
		{"lock", "remove", ids.lock[2]}} {
		if err := l.observe(r, node0, args...); err != nil {
			return err
		}
	}
	if _, err := l.syncHead(r); err != nil {
		return err
	}
	if err := lockStatusOf(r.ctx, r.nodes[1], "re-signed by node0", signedBy(ids.lock[0])); err != nil {
		return err
	}
	if err := l.stage(r, "re-signed"); err != nil {
		return err
	}
	if err := l.observe(r, node0, "lock", "remove", "--re-sign=false", ids.lock[1]); err != nil {
		return err
	}
	if _, err := l.syncHead(r); err != nil {
		return err
	}
	if err := awaitLock(r.ctx, r, "removed", []int{1, 1, 2}); err != nil {
		return err
	}
	if err := l.stage(r, "removed"); err != nil {
		return err
	}
	return l.observe(r, node0, "lock", "remove", "--re-sign=false", ids.lock[0])
}

// disallowedIDs reads Persist.DisallowedTKAStateIDs in a node's stored prefs.
func disallowedIDs(n *node) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(n.dir, "state"))
	if err != nil {
		return nil, err
	}
	var store map[string][]byte
	var prefs struct {
		Config struct{ DisallowedTKAStateIDs []string }
	}
	if err := json.Unmarshal(raw, &store); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(store[string(store["_current-profile"])], &prefs); err != nil {
		return nil, err
	}
	return prefs.Config.DisallowedTKAStateIDs, nil
}

func (l *lockNormalizer) recordLocalLock(r scenarioRun, n *node, stage string, wantIDs int) error {
	ids, err := disallowedIDs(n)
	if err != nil {
		return err
	}
	omitted, err := n.omits("tailnetlock")
	if err != nil {
		return err
	}
	if omitted {
		wantIDs = 0
	}
	r.record(stage+".node2.disallowed", len(ids))
	r.record(stage+".node2.dir", lockDir(n, r.t.control.TKAHead()))
	for _, args := range lockReadCommands[1:] {
		if err := l.observe(r, n, args...); err != nil {
			return err
		}
	}
	views, err := lockViews(r.ctx, []*node{n})
	if err != nil {
		return err
	}
	r.record(stage+".node2", views[0])
	if len(ids) != wantIDs {
		return fail("%s: node%d saved %d disallowed state IDs, want %d", stage, n.index, len(ids), wantIDs)
	}
	if omitted {
		return nil
	}
	ip, err := r.nodes[0].ipv4(r.ctx)
	if err != nil {
		return err
	}
	_, _, code, err := n.cli(r.ctx, "ping", "--tsmp", "--c=1", "--timeout=1s", ip)
	if err != nil {
		return err
	}
	r.record(stage+".node2.ping.node0", code == 0)
	return nil
}

func expectLockLog(n *node, message string) error {
	omitted, err := n.omits("tailnetlock")
	if err != nil || omitted {
		return err
	}
	log, err := os.ReadFile(n.log.Name())
	if err != nil {
		return err
	}
	if !strings.Contains(string(log), message) {
		return fail("node%d daemon log lacks %q", n.index, message)
	}
	return nil
}

// Hold updates to inspect the local disable, then send a new netmap to restore lock.
// Restart across implementations both after that netmap and with the disable still saved.
func lockLocalDisable(r scenarioRun, l *lockNormalizer, ids lockIDs) error {
	node2 := r.nodes[2]
	var k key.NodePublic
	if err := k.UnmarshalText([]byte(ids.node[2])); err != nil {
		return err
	}
	release := r.t.control.HoldUpdates(k)
	defer release()
	for _, args := range [][]string{{"lock", "local-disable"}, {"lock", "local-disable"}} {
		if err := l.observe(r, node2, args...); err != nil {
			return err
		}
	}
	if err := l.recordLocalLock(r, node2, "local-disabled", 1); err != nil {
		return err
	}
	r.t.control.AddDNSRecords(tailcfg.DNSRecord{Name: "lock-update.tail.test", Type: "A", Value: "192.0.2.27"})
	release()
	head := r.t.control.TKAHead()
	if err := awaitLockHead(r.ctx, []*node{node2}, head); err != nil {
		return err
	}
	if err := r.waitRunning(node2); err != nil {
		return err
	}
	if err := expectLockLog(node2, "tkaSyncIfNeeded: isEnabled=false, wantEnabled=true, nodeHead=<not-enabled>, netmapHead="+head.String()); err != nil {
		return err
	}
	if err := l.recordLocalLock(r, node2, "local-disable.netmap", 0); err != nil {
		return err
	}
	if err := node2.restart(r.ctx, node2.impl.otherDaemon()); err != nil {
		return err
	}
	if err := r.waitRunning(node2); err != nil {
		return err
	}
	if err := expectLockLog(node2, "tka initialized at head "+head.String()); err != nil {
		return err
	}
	if err := l.recordLocalLock(r, node2, "local-disable.netmap-restart", 0); err != nil {
		return err
	}
	release = r.t.control.HoldUpdates(k)
	defer release()
	if err := l.observe(r, node2, "lock", "local-disable"); err != nil {
		return err
	}
	bootstraps := r.t.control.TKABootstraps()
	node2.stop()
	release()
	if err := node2.start(r.ctx, node2.impl.otherDaemon()); err != nil {
		return err
	}
	if err := awaitBootstrap(r, node2, bootstraps); err != nil {
		return err
	}
	if err := r.waitRunning(node2); err != nil {
		return err
	}
	if err := l.recordLocalLock(r, node2, "local-disable.held-restart", 1); err != nil {
		return err
	}
	stateIDs, err := disallowedIDs(node2)
	if err != nil || len(stateIDs) == 0 {
		return err
	}
	return expectLockLog(node2, fmt.Sprintf("TKA sync error: bootstrap: TKA with stateID of %q is disallowed on this node", stateIDs[0]))
}

// awaitBootstrap waits until n, restarted with lock disabled locally, has asked control for
// the lock bootstrap its first netmap calls for. A build without tailnet lock never asks.
func awaitBootstrap(r scenarioRun, n *node, before int64) error {
	status, err := n.readLockStatus(r.ctx)
	if err != nil || status.omitted() {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	err = sys.WaitFor(ctx, func() (bool, error) { return r.t.control.TKABootstraps() > before, nil })
	if err != nil {
		return fail("node%d asked control for no lock bootstrap after its restart: %v", n.index, err)
	}
	return nil
}
