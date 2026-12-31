// lock-revoke continued: node0 wraps a pre-auth key (lock sign tskey-auth-...), which trusts
// a new key for it, and node2 comes back as a new node, node3, joining with the wrapped key:
// control gets the plain key and a signature by the wrapped key's credential, so the other
// nodes keep node3 as a peer. Then node0 verifies signing deeplinks: one its authority made,
// and changed ones.

package scenario

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const lockAuthKey = "tskey-auth-kWRAP1CNTRL-0123456789abcdef"

var lockWrappedKey = regexp.MustCompile(`--TL[A-Za-z0-9+/]+-[A-Za-z0-9+/]+`)

// lockWrap: node0 wraps the auth key; it returns the wrapped key, or one made up when the
// build has no tailnet lock, so the join still shows what control receives.
func lockWrap(r scenarioRun, l *lockNormalizer) (string, error) {
	node0 := r.nodes[0]
	stdout, stderr, code, err := node0.cli(r.ctx, "lock", "sign", lockAuthKey)
	if err != nil {
		return "", err
	}
	r.record("node0.wrap", cliStreams{Exit: code,
		Stdout: l.text(lockWrappedKey.ReplaceAllString(stdout, "--TL<credential>-<key>")),
		Stderr: l.text(strings.TrimSpace(stderr))})
	wrapped := strings.TrimSpace(stdout)
	_, isWrapped, sig, priv := tka.DecodeWrappedAuthkey(wrapped, logger.Discard)
	if !isWrapped {
		r.record("wrapped", "none")
		return lockAuthKey + "--TLAAAA-AAAA", nil
	}
	r.record("wrapped", map[string]any{"kind": sig.SigKind.String(), "private": len(priv),
		"keyID": "<" + l.label("lockkey", strings.TrimPrefix(key.NLPublicFromEd25519Unsafe(sig.KeyID).CLIString(), "tlpub:")) + ">"})
	if _, err := l.syncHead(r); err != nil {
		return "", err
	}
	return wrapped, l.observe(r, node0, "lock", "status")
}

// lockJoin: node2 starts again with no state and joins as node3 with the wrapped key.
func lockJoin(r scenarioRun, l *lockNormalizer, wrapped string) error {
	node2 := r.nodes[2]
	node2.stop()
	for _, name := range []string{"state", "tka-profiles"} {
		if err := os.RemoveAll(filepath.Join(node2.dir, name)); err != nil {
			return err
		}
	}
	if err := node2.start(r.ctx, node2.impl); err != nil {
		return err
	}
	args := loginArgs([]string{"up"}, r.t.url, loginOptions{
		hostname: "node3", netfilter: "off", timeout: 20 * time.Second, afterHostname: []string{"--auth-key=" + wrapped},
	})
	_, stderr, code, err := node2.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	r.record("node3.up", cliError{Exit: code, Stderr: strings.TrimSpace(stderr)})
	nk, err := node2.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	sent, ok := r.t.control.RegisteredAuthKey(nk)
	r.record("node3.registered", map[string]any{"withAuthKey": ok, "plain": sent == lockAuthKey,
		"wrapped": sent == wrapped})
	if err := awaitLock(r.ctx, r, "joined", []int{2, 2, 2}); err != nil {
		return err
	}
	return l.observe(r, node2, "lock", "status")
}

// lockDeeplinks: node0 verifies a deeplink its authority made (with the reference's
// NewDeeplink over node0's stored chain), and changed ones.
func lockDeeplinks(r scenarioRun, l *lockNormalizer) error {
	node0 := r.nodes[0]
	valid := "tailscale://sign-device/v1/?nk=x"
	dirs, _ := filepath.Glob(filepath.Join(node0.dir, "tka-profiles", "*"))
	for _, dir := range dirs {
		chonk, err := tka.ChonkDir(dir)
		if err != nil {
			return err
		}
		a, err := tka.Open(chonk)
		if err != nil {
			return err
		}
		valid, err = a.NewDeeplink(tka.NewDeeplinkParams{NodeKey: "nodekey:" + strings.Repeat("ab", 32),
			TLPub: "tlpub:" + strings.Repeat("cd", 32), DeviceName: "my laptop", OSName: "linux",
			LoginName: "user@example.com"})
		if err != nil {
			return err
		}
	}
	i := strings.Index(valid, "hm=") + 3
	flipped := valid
	if i >= 3 && i < len(valid) {
		c := "0"
		if valid[i] == '0' {
			c = "1"
		}
		flipped = valid[:i] + c + valid[i+1:]
	}
	var reqs [][3]string
	for _, u := range []string{valid, flipped, strings.Replace(valid, "tailscale://", "https://", 1),
		strings.Replace(valid, "/v1/", "/v2/", 1), strings.Replace(valid, "em=", "x=", 1),
		valid + "#%zz", "tailscale://sign-device/v1/?nk=a%zz"} {
		body, _ := json.Marshal(map[string]string{"URL": u})
		reqs = append(reqs, [3]string{"POST", "tka/verify-deeplink", string(body)})
	}
	reqs = append(reqs, [3]string{"POST", "tka/verify-deeplink", `{"URL":5}`})
	return l.lockAPI(r, node0, reqs)
}

func lockWrapScenario(r scenarioRun, l *lockNormalizer) error {
	wrapped, err := lockWrap(r, l)
	if err != nil {
		return err
	}
	if err := lockJoin(r, l, wrapped); err != nil {
		return err
	}
	return lockDeeplinks(r, l)
}
