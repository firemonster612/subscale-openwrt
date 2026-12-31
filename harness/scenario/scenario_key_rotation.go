// Node key rotation: node0 replaces its node key in each way the reference does, with
// node1 as its peer. Each row records node0's CLI output, its node key and the OldNodeKey
// control last saw (named key#N by when node0 first showed it, never by value), what
// control kept of the previous key, and whether node1 still reaches node0.

package scenario

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "key-rotation", nodes: 2, matrix: matrixPairings, run: bodyRun(keyRotation)})
}

var authPath = regexp.MustCompile(`/auth/[0-9a-f]+`)

type rotation struct {
	r       scenarioRun
	n, peer *node
	labels  labeller
	before  string // node0's key when the row started
}

// name is a key's label: key#N by first appearance, or none for the zero key.
func (k *rotation) name(nodeKey string) string {
	if nodeKey == "" || nodeKey == (key.NodePublic{}).String() {
		return "none"
	}
	return k.labels.label("key", nodeKey)
}

func (k *rotation) currentKey() (string, error) {
	st, err := k.n.status(k.r.ctx)
	if err != nil || st.Self == nil {
		return "", err
	}
	return st.Self.PublicKey, nil
}

// cli runs node0's CLI with up's flags after args, recording its output.
func (k *rotation) cli(args ...string) (string, string, int, error) {
	if args[0] == "up" || args[0] == "login" {
		args = loginArgs(args, k.r.t.url, loginOptions{hostname: k.n.hostname(), netfilter: "off"})
	}
	stdout, stderr, code, err := k.n.cli(k.r.ctx, args...)
	k.r.record("rotation.cli", cliResult{Args: args, Exit: code,
		Stdout: authPath.ReplaceAllString(strings.TrimSpace(stdout), "/auth/<id>"),
		Stderr: authPath.ReplaceAllString(strings.TrimSpace(stderr), "/auth/<id>")})
	return stdout, stderr, code, err
}

// interactive runs args while completing the auth URL node0 shows; with abandon it never
// completes it.
func (k *rotation) interactive(abandon bool, args ...string) error {
	done := make(chan error, 1)
	go func() {
		_, _, _, err := k.cli(args...)
		done <- err
	}()
	if !abandon {
		ctx, cancel := context.WithTimeout(k.r.ctx, 20*time.Second)
		var url string
		err := sys.WaitFor(ctx, func() (bool, error) {
			st, err := k.n.status(ctx)
			url = st.AuthURL
			return url != "", err
		})
		cancel()
		if err != nil {
			return fail("no auth URL: %v", err)
		}
		if !k.r.t.control.CompleteAuth(url) {
			return fail("auth URL unknown to control")
		}
	}
	return <-done
}

// waitRunning waits until node0 runs with a key other than avoid ("" for any key).
func (k *rotation) waitRunning(avoid string) error {
	ctx, cancel := context.WithTimeout(k.r.ctx, 30*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		st, err := k.n.status(ctx)
		return err == nil && st.BackendState == "Running" && st.Self != nil && st.Self.PublicKey != avoid, nil
	})
}

// reach waits until node1 knows node0 by its current key and pings it.
func (k *rotation) reach(current string) string {
	ctx, cancel := context.WithTimeout(k.r.ctx, 30*time.Second)
	defer cancel()
	ip, err := k.n.ipv4(ctx)
	if err != nil {
		return "no address"
	}
	err = sys.WaitFor(ctx, func() (bool, error) {
		st, err := k.peer.status(ctx)
		if err != nil || st.Peer[current] == nil {
			return false, nil
		}
		return sys.InNetns(ctx, k.peer.netns(), "ping", "-c", "1", "-W", "1",
			ip).Run() == nil, nil
	})
	if err != nil {
		return "unreachable"
	}
	return "reachable"
}

// row records what a step left: node0's key, control's view of it and node1's reach.
func (k *rotation) row(name string, withOld bool) error {
	current, err := k.currentKey()
	if err != nil {
		return err
	}
	out := map[string]any{"key": k.name(current), "peer": k.reach(current)}
	if withOld {
		last, ok := k.r.t.control.LastRegister("node0")
		if !ok {
			return fail("%s: node0 never registered", name)
		}
		out["registered"] = k.name(last.NodeKey.String())
		out["old key"] = k.name(last.OldNodeKey.String())
	}
	if current != k.before {
		var prev key.NodePublic
		if err := prev.UnmarshalText([]byte(k.before)); err != nil {
			return err
		}
		out["previous key at control"] = "retired"
		if k.r.t.control.Node(prev) != nil {
			out["previous key at control"] = "kept"
		}
	}
	k.r.record("rotation."+name, out)
	k.before = current
	return nil
}

func keyRotation(r scenarioRun) error {
	k := &rotation{r: r, n: r.nodes[0], peer: r.nodes[1]}
	var err error
	if k.before, err = k.currentKey(); err != nil {
		return err
	}
	k.name(k.before)
	steps := []func() error{k.forceReauth, k.abandon, k.expiry, k.swap, k.relogin}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// forceReauth: up --force-reauth with an auth key, then interactively through the auth URL.
func (k *rotation) forceReauth() error {
	if _, _, _, err := k.cli("up", "--force-reauth", "--auth-key=tskey-auth-rotation", "--timeout=20s"); err != nil {
		return err
	}
	if err := k.row("force-reauth-authkey", true); err != nil {
		return err
	}
	k.r.t.control.SetRequireAuth(true)
	if err := k.interactive(false, "up", "--force-reauth", "--timeout=20s"); err != nil {
		return err
	}
	return k.row("force-reauth-interactive", true)
}

// abandon: an interactive login nobody finishes, then a restart; the old key keeps working.
func (k *rotation) abandon() error {
	if err := k.interactive(true, "up", "--force-reauth", "--timeout=3s"); err != nil {
		return err
	}
	if err := k.row("abandoned", false); err != nil {
		return err
	}
	if err := k.n.restart(k.r.ctx, k.n.impl); err != nil {
		return err
	}
	if err := k.waitRunning(""); err != nil {
		return fail("restart after an abandoned login: %v", err)
	}
	k.r.t.control.SetRequireAuth(false)
	return k.row("abandoned-restart", false)
}

func (k *rotation) expire() error {
	var current key.NodePublic
	if err := current.UnmarshalText([]byte(k.before)); err != nil {
		return err
	}
	if !k.r.t.control.ExpireNodeKey(current) {
		return fail("control does not know node0's key")
	}
	return nil
}

// expiry: an expired key replaced by up, then one that expired while the daemon was down.
func (k *rotation) expiry() error {
	if err := k.expire(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(k.r.ctx, 20*time.Second)
	err := sys.WaitFor(ctx, func() (bool, error) {
		st, err := k.n.status(ctx)
		return err == nil && st.BackendState == "NeedsLogin", nil
	})
	cancel()
	k.r.record("rotation.expired", map[string]any{"NeedsLogin": err == nil})
	if _, _, _, err := k.cli("up", "--timeout=20s"); err != nil {
		return err
	}
	if err := k.row("expired-up", true); err != nil {
		return err
	}
	k.n.stop()
	if err := k.expire(); err != nil {
		return err
	}
	if err := k.n.start(k.r.ctx, k.n.impl); err != nil {
		return err
	}
	if err := k.waitRunning(k.before); err != nil {
		return fail("restart with an expired key: %v", err)
	}
	return k.row("expired-restart", true)
}

// swap: the other daemon continues from this one's state, then this one again.
func (k *rotation) swap() error {
	original := k.n.impl
	for i, impl := range []pairing{original.otherDaemon(), original} {
		if err := k.n.restart(k.r.ctx, impl); err != nil {
			return err
		}
		if err := k.waitRunning(""); err != nil {
			return fail("swap %d: %v", i, err)
		}
		if err := k.row(fmt.Sprintf("swap%d", i), true); err != nil {
			return err
		}
	}
	return nil
}

// relogin: logout, then an interactive login, a new profile with its own key.
func (k *rotation) relogin() error {
	if _, _, _, err := k.cli("logout"); err != nil {
		return err
	}
	k.r.t.control.SetRequireAuth(true)
	if err := k.interactive(false, "login"); err != nil {
		return err
	}
	if err := k.waitRunning(""); err != nil {
		return err
	}
	k.r.t.control.SetRequireAuth(false)
	return k.row("relogin", true)
}
