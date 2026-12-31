// Check profile identities and prefs across switches and daemon implementations.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/ipn"
)

func init() {
	register(scenarioDef{name: "profiles", nodes: 2, setup: func(r *scenarioRun) error {
		r.t.control.AllNodesSameUser = false
		return nil
	}, matrix: matrixPairings, run: idleRun(profiles)})
}

func profileNormalize(v any, ids map[string]string) any {
	switch value := v.(type) {
	case string:
		for id, name := range ids {
			value = regexp.MustCompile(`\b`+regexp.QuoteMeta(id)+`\b`).ReplaceAllString(value, name)
		}
		return value
	case map[string]any:
		for k, child := range value {
			value[k] = profileNormalize(child, ids)
		}
	case []any:
		for i, child := range value {
			value[i] = profileNormalize(child, ids)
		}
	}
	return v
}

func profileList(ctx context.Context, n *node) ([]ipn.LoginProfile, error) {
	body, err := n.localAPI(ctx, "/localapi/v0/profiles/")
	var profiles []ipn.LoginProfile
	if err == nil {
		err = json.Unmarshal([]byte(body), &profiles)
	}
	return profiles, err
}

func profileCLI(r scenarioRun, n *node, want int, args ...string) error {
	out, stderr, code, err := n.cli(r.ctx, args...)
	r.record("profiles.cli", cliResult{Args: args, Stdout: out, Stderr: stderr, Exit: code})
	if err != nil {
		return err
	}
	if code != want {
		return fail("%v: exit %d, want %d: %s%s", args, code, want, out, stderr)
	}
	return nil
}

func profilePing(r scenarioRun, n, peer *node, key string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		st, err := n.status(ctx)
		return st.BackendState == "Running" && st.Self.PublicKey == key, err
	}); err != nil {
		return fmt.Errorf("profile key did not resume: %w", err)
	}
	ips, err := peer.ipv4(ctx)
	if err != nil {
		return fail("peer address: %v", err)
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		_, _, code, err := n.cli(ctx, "ping", "--c=1", "--timeout=1s", "--until-direct=false", ips)
		return code == 0, err
	}); err != nil {
		return fmt.Errorf("ping after profile switch: %w", err)
	}
	r.record("profiles.ping", "pong with saved node key")
	return nil
}

func profiles(r scenarioRun) error {
	nodes := r.nodes
	n := nodes[0]
	if err := profileCapacity(r, n); err != nil {
		return err
	}
	ids := map[string]string{}
	outerRecord := r.record
	r.record = func(k string, v any) {
		var value any
		if err := json.Unmarshal([]byte(jsonText(v)), &value); err != nil {
			panic(err)
		}
		outerRecord(k, profileNormalize(value, ids))
	}
	for _, args := range [][]string{{"switch"}, {"switch", "--json"}, {"switch", "remove"}, {"switch", "missing"}} {
		if err := profileCLI(r, n, 1, args...); err != nil {
			return err
		}
	}
	if err := profileAPIMethods(r, n); err != nil {
		return err
	}
	for _, p := range nodes {
		if err := profileCLI(r, p, 0, p.upArgs(r.t.url, 20*time.Second)...); err != nil {
			return err
		}
	}
	if err := profileCLI(r, n, 0, "set", "--nickname=alpha"); err != nil {
		return err
	}
	a, err := n.status(r.ctx)
	if err != nil {
		return err
	}
	if err := profileCLI(r, n, 0, loginArgs([]string{"login"}, r.t.url, loginOptions{
		hostname: "second", netfilter: "off", afterHostname: []string{"--nickname=beta", "--host-routes=true"},
	})...); err != nil {
		return err
	}
	b, err := n.status(r.ctx)
	if err != nil || a.Self.PublicKey == b.Self.PublicKey {
		return fail("second login did not create a new node key: %v", err)
	}
	all, err := profileList(r.ctx, n)
	if err != nil || len(all) != 2 || all[0].UserProfile.ID == all[1].UserProfile.ID {
		return fail("expected two accounts: %v: %v", all, err)
	}
	for i, p := range all {
		ids[string(p.ID)] = fmt.Sprintf("profile%d", i)
	}
	if err := profileSwitches(r, all, []string{a.Self.PublicKey, b.Self.PublicKey}); err != nil {
		return err
	}
	if err := profileRestarts(r, all, []string{a.Self.PublicKey, b.Self.PublicKey}); err != nil {
		return err
	}
	if err := profileResetAuth(r, n); err != nil {
		return err
	}
	if err := profilePing(r, n, nodes[1], b.Self.PublicKey); err != nil {
		return err
	}
	return profileRemoval(r, n)
}

func profileResetAuth(r scenarioRun, n *node) error {
	path := filepath.Join(n.dir, "state")
	saved, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := recordAPI(r, n, "POST", "reset-auth", ""); err != nil {
		return err
	}
	cleared, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var store map[string][]byte
	if err := json.Unmarshal(cleared, &store); err != nil {
		return err
	}
	for k := range store {
		if k == "_machinekey" || strings.HasPrefix(k, "profile-") {
			return fail("reset-auth retained %s", k)
		}
	}
	for _, endpoint := range []string{"profiles/", "profiles/current"} {
		if err := recordAPI(r, n, "GET", endpoint, ""); err != nil {
			return err
		}
	}
	// Restore the two saved logins to exercise logout and remove on the same accounts.
	n.stop()
	if err := os.WriteFile(path, saved, 0600); err != nil {
		return err
	}
	return n.start(r.ctx, n.impl)
}

func profileSwitches(r scenarioRun, all []ipn.LoginProfile, keys []string) error {
	n := r.nodes[0]
	for _, args := range [][]string{{"set", "--nickname=bé<&>ta"}, {"switch", "bé<&>ta"}, {"set", "--nickname=beta"}} {
		if err := profileCLI(r, n, 0, args...); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"switch", "--list"}, {"switch", "--list", "--json"},
		{"switch", "beta"}, {"switch", "remove", "beta"}, {"switch", "--json", "alpha"},
		{"switch", "remove", "missing"}, {"switch", "too", "many"}} {
		want := 0
		if len(args) == 3 && args[1] == "--json" || args[len(args)-1] == "missing" || args[len(args)-1] == "many" {
			want = 1
		}
		if err := profileCLI(r, n, want, args...); err != nil {
			return err
		}
	}
	for _, i := range []int{0, 1, 0, 1} {
		arg := string(all[i].ID)
		if i == 0 {
			arg = all[i].Name
		}
		if err := profileCLI(r, n, 0, "switch", arg); err != nil {
			return err
		}
		if err := profilePing(r, n, r.nodes[1], keys[i]); err != nil {
			return err
		}
		if err := profileCLI(r, n, 0, "get", "hostname"); err != nil {
			return err
		}
		for _, path := range []string{"profiles/", "profiles/current", "profiles/" + string(all[i].ID)} {
			if err := recordAPI(r, n, "GET", path, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

func profileRestarts(r scenarioRun, all []ipn.LoginProfile, keys []string) error {
	n := r.nodes[0]
	original := n.impl
	// The same directory is loaded first by its owner, then the other daemon,
	// then the owner again. Both writers must preserve both profiles.
	for _, impl := range []pairing{original, original.otherDaemon(), original} {
		if err := n.restart(r.ctx, impl); err != nil {
			return err
		}
		if err := profilePing(r, n, r.nodes[1], keys[1]); err != nil {
			return err
		}
		for i, p := range all {
			if err := profileCLI(r, n, 0, "switch", string(p.ID)); err != nil {
				return err
			}
			if err := profilePing(r, n, r.nodes[1], keys[i]); err != nil {
				return err
			}
		}
		if err := profileCLI(r, n, 0, "switch", "--list", "--json"); err != nil {
			return err
		}
	}
	return nil
}

func profileRemoval(r scenarioRun, n *node) error {
	if err := profileCLI(r, n, 0, "logout", "--reason=maintenance"); err != nil {
		return err
	}
	if err := profileCLI(r, n, 0, "switch", "--list"); err != nil {
		return err
	}
	if err := profileCLI(r, n, 0, "switch", "alpha"); err != nil {
		return err
	}
	if err := profileCLI(r, n, 1, "login", "--login-server=bad", "extra"); err != nil {
		// The reference switches to an empty profile before validating arguments.
		return err
	}
	if err := profileCLI(r, n, 0, "switch", "alpha"); err != nil {
		return err
	}
	if err := recordAPI(r, n, "PUT", "profiles/", ""); err != nil {
		return err
	}
	if err := profileCLI(r, n, 0, "switch", "remove", "alpha"); err != nil {
		return err
	}
	return recordAPI(r, n, "POST", "reset-auth", "")
}

func profileAPIMethods(r scenarioRun, n *node) error {
	for _, path := range []string{"profiles/", "profiles/current", "profiles/missing", "profiles/%6dissing", "reset-auth"} {
		for _, method := range []string{"GET", "HEAD", "PATCH", "POST", "DELETE"} {
			if err := recordAPI(r, n, method, path, ""); err != nil {
				return err
			}
		}
	}
	return nil
}
