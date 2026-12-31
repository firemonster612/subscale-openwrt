// Revoking compromised tailnet lock keys. While lock is off, revoke-keys, lock sign with an
// auth key, tskey-wrap and their LocalAPI routes are refused, with their argument errors.
// node0 initializes lock trusting node0's and node1's keys; node1's key, "compromised", adds
// node2's key and re-signs node2. Revoking an unknown key or every key is refused. node0
// generates the recovery AUM (the same with --fork-from naming the genesis), may not co-sign
// it again, node2 co-signs it (its key is not trusted at the fork point, so control refuses
// the submission), node1 co-signs it and node0 finishes: every node reaches the new head,
// trusts node0's and node2's keys, and drops node2, whose signature was node1's.
// lock_wrap_key.go continues with a wrapped auth key and deeplinks.

package scenario

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"tailscale.com/tka"
)

func init() {
	register(scenarioDef{name: "lock-revoke", nodes: 3, matrix: matrixSubsets, cross: crossEvery, run: bodyRun(lockRevokeScenario)})
}

// lockRecoveryPaths are revoke-keys', wrapping's and deeplink verification's LocalAPI
// routes; localapi-head checks them with the other routes.
var lockRecoveryPaths = []string{"tka/generate-recovery-aum", "tka/cosign-recovery-aum",
	"tka/submit-recovery-aum", "tka/wrap-preauth-key", "tka/verify-deeplink"}

var (
	lockAUMHex  = regexp.MustCompile(`\b[0-9A-F]{100,}\b`)
	lockCommand = regexp.MustCompile(`--(cosign|finish) ([0-9A-F]+)`)
)

// recoveryAUM is the recovery AUM the last command printed, or "" without one.
func recoveryAUM(stdout string) string {
	m := lockCommand.FindStringSubmatch(stdout)
	if m == nil {
		return ""
	}
	return m[2]
}

// describeAUM records what a recovery AUM holds, in the normalizer's labels.
func (l *lockNormalizer) describeAUM(r scenarioRun, name, blob string) {
	var a tka.AUM
	b, _ := hex.DecodeString(blob)
	if blob == "" || a.Unserialize(b) != nil {
		r.record(name, "none")
		return
	}
	d := map[string]any{"kind": a.MessageKind.String(), "signers": []string{}, "keys": []string{}}
	if parent, ok := a.Parent(); ok {
		d["parent"] = "<" + l.label("aum", parent.String()) + ">"
	}
	for _, s := range a.Signatures {
		d["signers"] = append(d["signers"].([]string), "<"+l.label("lockkey", hex.EncodeToString(s.KeyID))+">")
	}
	if a.State != nil {
		for _, k := range a.State.Keys {
			d["keys"] = append(d["keys"].([]string), "<"+l.label("lockkey", hex.EncodeToString(k.Public))+">")
		}
	}
	r.record(name, d)
}

// revoke runs revoke-keys on n, records it, and returns the AUM it printed.
func (l *lockNormalizer) revoke(r scenarioRun, n *node, args ...string) (string, error) {
	args = append([]string{"lock", "revoke-keys"}, args...)
	stdout, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return "", err
	}
	stdout = strings.ReplaceAll(stdout, n.dir, "<node dir>")
	r.record(fmt.Sprintf("node%d.cli", n.index), lockCLIResult{
		Args: l.text(strings.Join(args, " ")), Exit: code, Stdout: l.text(stdout),
		Stderr: l.text(lockInformCall.ReplaceAllString(strings.TrimSpace(stderr), "control.Inform(<AUMs>...")),
	})
	return recoveryAUM(stdout), nil
}

// lockInformCall is test control's refusal of an AUM, which prints the AUMs in Go syntax;
// ours cuts the text at 512 bytes, inside them.
var lockInformCall = regexp.MustCompile(`control\.Inform\(.*`)

// lockRevokeOff: the new commands and routes while lock is off.
func lockRevokeOff(r scenarioRun, l *lockNormalizer, ids lockIDs) error {
	node0 := r.nodes[0]
	for _, args := range [][]string{
		{"lock", "revoke-keys"}, {"lock", "revoke-keys", ids.lock[1]},
		{"lock", "revoke-keys", "--fork-from=ZZ", ids.lock[1]},
		{"lock", "revoke-keys", "--fork-from=" + strings.Repeat("g", 64), ids.lock[1]},
		{"lock", "revoke-keys", "--fork-from=" + strings.Repeat("A", 51) + "1", ids.lock[1]},
		{"lock", "revoke-keys", "--cosign", "zz"}, {"lock", "revoke-keys", "--finish", "abc"},
		{"lock", "revoke-keys", "disablement:00"},
		{"lock", "sign", "tskey-auth-kOFF-secret"}, {"lock", "sign", "tskey-auth-kOFF-secret", "x"},
		{"lock", "tskey-wrap", "a", "b"}, {"lock", "tskey-wrap", "tskey-auth-k--TLabc-def"},
	} {
		if err := l.observe(r, node0, args...); err != nil {
			return err
		}
	}
	// Not decoded the same way: Go names its CBOR error; the exit is compared.
	_, _, code, err := node0.cli(r.ctx, "lock", "revoke-keys", "--cosign", "00")
	if err != nil {
		return err
	}
	r.record("node0.undecodable-aum.exit", code)
	priv := "nlpriv:" + strings.Repeat("11", 64)
	reqs := [][3]string{{"POST", "tka/generate-recovery-aum", "{"},
		{"POST", "tka/generate-recovery-aum", `{"ForkFrom":"x"}`},
		{"POST", "tka/generate-recovery-aum", `{"Keys":null}`},
		{"POST", "tka/cosign-recovery-aum", "garbage"}, {"POST", "tka/submit-recovery-aum", ""},
		{"POST", "tka/wrap-preauth-key", `{"TKAKey":"nope"}`},
		{"POST", "tka/wrap-preauth-key", `{"TSKey":"k","TKAKey":"` + priv + `"}`},
		{"POST", "tka/verify-deeplink", `{"URL":"tailscale://sign-device/v1/"}`},
		{"POST", "tka/verify-deeplink", "["}}
	for _, path := range lockRecoveryPaths {
		reqs = append(reqs, [3]string{"GET", path, ""})
	}
	return l.lockAPI(r, node0, reqs)
}

// lockRevokeSetup: node0 locks the tailnet trusting node0 and node1; node1's key adds
// node2's and signs node2. It returns the genesis head.
func lockRevokeSetup(r scenarioRun, l *lockNormalizer, ids lockIDs) (tka.AUMHash, error) {
	node0, node1, node2 := r.nodes[0], r.nodes[1], r.nodes[2]
	r.t.control.EnableTailnetLock()
	if err := lockAllowed(r.ctx, node0); err != nil {
		return tka.AUMHash{}, fail("tailnet-lock capability: %v", err)
	}
	if err := l.observe(r, node0, "lock", "init", "--confirm", "--gen-disablements", "1", ids.lock[0], ids.lock[1]); err != nil {
		return tka.AUMHash{}, err
	}
	genesis, err := l.syncHead(r)
	if err != nil {
		return genesis, err
	}
	if err := l.observe(r, node1, "lock", "add", ids.lock[2]); err != nil {
		return genesis, err
	}
	if _, err := l.syncHead(r); err != nil {
		return genesis, err
	}
	if err := l.observe(r, node1, "lock", "sign", ids.node[2]); err != nil {
		return genesis, err
	}
	if err := lockStatusOf(r.ctx, node2, "signed by node1's key", signedBy(ids.lock[1])); err != nil {
		return genesis, err
	}
	return genesis, awaitLock(r.ctx, r, "compromised", []int{2, 2, 2})
}

// lockRevokeRecover: the refusals, then generation, co-signing and submission.
func lockRevokeRecover(r scenarioRun, l *lockNormalizer, ids lockIDs, genesis tka.AUMHash) error {
	node0, node1, node2 := r.nodes[0], r.nodes[1], r.nodes[2]
	if _, err := l.revoke(r, node0, randomKey("tlpub:")); err != nil {
		return err
	}
	if _, err := l.revoke(r, node0, ids.lock[0], ids.lock[1], ids.lock[2]); err != nil {
		return err
	}
	aum, err := l.revoke(r, node0, ids.lock[1])
	if err != nil {
		return err
	}
	l.describeAUM(r, "generated", aum)
	for _, from := range []string{hex.EncodeToString(genesis[:]), genesis.String()} {
		forked, err := l.revoke(r, node0, "--fork-from="+from, ids.lock[1])
		if err != nil {
			return err
		}
		r.record("fork-from-genesis.same", forked == aum)
	}
	if _, err := l.revoke(r, node0, "--cosign", aum); err != nil { // already signed
		return err
	}
	untrusted, err := l.revoke(r, node2, "--cosign", aum)
	if err != nil {
		return err
	}
	if _, err := l.revoke(r, node2, "--finish", untrusted); err != nil { // control refuses it
		return err
	}
	cosigned, err := l.revoke(r, node1, "--cosign", aum)
	if err != nil {
		return err
	}
	l.describeAUM(r, "cosigned", cosigned)
	if _, err := l.revoke(r, node0, "--finish", cosigned); err != nil {
		return err
	}
	head, err := l.syncHead(r)
	if err != nil {
		return err
	}
	if err := awaitLock(r.ctx, r, "revoked", []int{1, 1, 2}); err != nil {
		return err
	}
	lockDirs(r, "revoked", head)
	if err := l.stage(r, "revoked"); err != nil {
		return err
	}
	_, err = l.revoke(r, node0, ids.lock[1]) // no longer trusted
	return err
}

func lockRevokeScenario(r scenarioRun) error {
	l := &lockNormalizer{}
	ids, err := lockIdentities(r)
	if err != nil {
		return err
	}
	if err := lockRevokeOff(r, l, ids); err != nil {
		return err
	}
	genesis, err := lockRevokeSetup(r, l, ids)
	if err != nil {
		return err
	}
	if err := lockRevokeRecover(r, l, ids, genesis); err != nil {
		return err
	}
	return lockWrapScenario(r, l)
}
