// Disabling tailnet lock for the tailnet. While lock is off, `lock disable` and its route are
// refused, with their argument errors, and `lock disablement-kdf` prints a value. node1
// initializes lock trusting node0's and node1's keys, and node0 removes node1's key without
// re-signing, so every node is locked out and filters every peer. A wrong secret is refused
// and lock stays on. With node2 offline, node0 disables lock with a right secret: node0 and
// node1 drop their lock state when control's netmap says lock is off, and node2 drops it at
// its next sync after it comes back. Disabling again is refused, and node0 locks the tailnet
// again with a new `lock init`.

package scenario

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"tailscale.com/tka"
)

func init() {
	register(scenarioDef{name: "lock-disable", nodes: 3, matrix: matrixSubsets, cross: crossEvery, run: bodyRun(lockDisableScenario)})
}

var lockSecretArg = regexp.MustCompile(`disablement-secret:[0-9A-F]{64}`)

// lockOff waits until n has no tailnet lock, then records its state directory and
// `lock status`.
func (l *lockNormalizer) lockOff(r scenarioRun, n *node, stage string) error {
	off := func(st lockStatusJSON) bool { return !st.Enabled }
	if err := lockStatusOf(r.ctx, n, "lock off", off); err != nil {
		return err
	}
	r.record(fmt.Sprintf("%s.node%d.dir", stage, n.index), lockDir(n, tka.AUMHash{}))
	return l.observe(r, n, "lock", "status")
}

// lockDisableOff: everything `lock disable` and `disablement-kdf` answer while lock is off.
func lockDisableOff(r scenarioRun, l *lockNormalizer) error {
	node0 := r.nodes[0]
	for _, args := range [][]string{
		{"lock", "disable"}, {"lock", "disable", "abc"}, {"lock", "disable", "disablement-secret:zz"},
		{"lock", "disable", "disablement:abc"}, {"lock", "disable", "disablement:00", "disablement:11"},
		{"lock", "disable", "disablement-secret:00"},
	} {
		if err := l.observe(r, node0, args...); err != nil {
			return err
		}
	}
	// disablement-kdf's values are compared as printed: they depend only on the secret.
	for _, args := range [][]string{
		{"lock", "disablement-kdf"}, {"lock", "disablement-kdf", "zz"}, {"lock", "disablement-kdf", "abc"},
		{"lock", "disablement-kdf", "a", "b"}, {"lock", "disablement-kdf", ""},
		{"lock", "disablement-kdf", strings.Repeat("5a", 32)},
	} {
		stdout, stderr, code, err := node0.cli(r.ctx, args...)
		if err != nil {
			return err
		}
		r.record("node0.kdf", cliResult{Args: args, Exit: code, Stdout: stdout,
			Stderr: strings.TrimSpace(stderr)})
	}
	return l.lockAPI(r, node0, [][3]string{{"GET", "tka/disable", ""}, {"POST", "tka/disable", "x"}})
}

// lockDisableInit: node1 initializes lock and node0 removes node1's key without re-signing,
// which locks every node out. It returns init's disablement secrets.
func lockDisableInit(r scenarioRun, l *lockNormalizer, ids lockIDs) ([]string, error) {
	node0, node1 := r.nodes[0], r.nodes[1]
	r.t.control.EnableTailnetLock()
	if err := lockAllowed(r.ctx, node1); err != nil {
		return nil, fail("tailnet-lock capability: %v", err)
	}
	args := []string{"lock", "init", "--confirm", "--gen-disablements", "2", ids.lock[0], ids.lock[1]}
	stdout, stderr, code, err := node1.cli(r.ctx, args...)
	if err != nil {
		return nil, err
	}
	r.record("node1.cli", lockCLIResult{Args: l.text(strings.Join(args, " ")), Exit: code,
		Stdout: l.text(stdout), Stderr: l.text(strings.TrimSpace(stderr))})
	secrets := lockSecretArg.FindAllString(stdout, -1)
	for len(secrets) < 2 { // a build without tailnet lock prints none
		secrets = append(secrets, "disablement-secret:"+strings.Repeat("0", 64))
	}
	if _, err := l.syncHead(r); err != nil {
		return nil, err
	}
	if err := l.observe(r, node0, "lock", "remove", "--re-sign=false", ids.lock[1]); err != nil {
		return nil, err
	}
	if _, err := l.syncHead(r); err != nil {
		return nil, err
	}
	return secrets, awaitLock(r.ctx, r, "locked-out", []int{0, 0, 0})
}

// lockDisableWrong: a wrong secret, from the CLI and LocalAPI, leaves lock on.
func lockDisableWrong(r scenarioRun, l *lockNormalizer) error {
	node0 := r.nodes[0]
	wrong := make([]byte, 32)
	_, _ = rand.Read(wrong)
	if err := l.observe(r, node0, "lock", "disable", "disablement-secret:"+strings.ToUpper(hex.EncodeToString(wrong))); err != nil {
		return err
	}
	if err := l.lockAPI(r, node0, [][3]string{{"POST", "tka/disable", "a wrong secret"}}); err != nil {
		return err
	}
	// Not `lock status`: the reference lists the two filtered peers in Go map order.
	status, body, err := node0.localAPIRequest(r.ctx, "GET", "/localapi/v0/tka/status", "")
	if err != nil {
		return err
	}
	var st lockStatusJSON
	_ = json.Unmarshal([]byte(body), &st)
	r.record("wrong.node0.enabled", map[string]any{"status": status, "enabled": st.Enabled})
	return nil
}

// lockDisableRight: node0 disables lock while node2 is offline; node2 learns of it once it
// is back.
func lockDisableRight(r scenarioRun, l *lockNormalizer, secrets []string) error {
	node0, node1, node2 := r.nodes[0], r.nodes[1], r.nodes[2]
	node2.stop()
	if err := l.observe(r, node0, "lock", "disable", secrets[0]); err != nil {
		return err
	}
	for _, n := range []*node{node0, node1} {
		if err := l.lockOff(r, n, "disabled"); err != nil {
			return err
		}
	}
	if err := awaitLockOn(r.ctx, r, []*node{node0, node1}, "disabled", []int{2, 2}); err != nil {
		return err
	}
	if err := node2.start(r.ctx, node2.impl); err != nil {
		return err
	}
	if err := l.lockOff(r, node2, "returned"); err != nil {
		return err
	}
	if err := awaitLock(r.ctx, r, "returned", []int{2, 2, 2}); err != nil {
		return err
	}
	return l.observe(r, node1, "lock", "disable", secrets[1])
}

// lockDisableReinit: node0 locks the tailnet again; every node is signed by its key.
func lockDisableReinit(r scenarioRun, l *lockNormalizer, ids lockIDs) error {
	node0 := r.nodes[0]
	if err := l.observe(r, node0, "lock", "init", "--confirm", "--gen-disablements", "1", ids.lock[0]); err != nil {
		return err
	}
	head, err := l.syncHead(r)
	if err != nil {
		return err
	}
	if err := awaitLock(r.ctx, r, "relocked", []int{2, 2, 2}); err != nil {
		return err
	}
	lockDirs(r, "relocked", head)
	return l.stage(r, "relocked")
}

func lockDisableScenario(r scenarioRun) error {
	l := &lockNormalizer{}
	ids, err := lockIdentities(r)
	if err != nil {
		return err
	}
	if err := lockDisableOff(r, l); err != nil {
		return err
	}
	secrets, err := lockDisableInit(r, l, ids)
	if err != nil {
		return err
	}
	if err := lockDisableWrong(r, l); err != nil {
		return err
	}
	if err := lockDisableRight(r, l, secrets); err != nil {
		return err
	}
	return lockDisableReinit(r, l, ids)
}
