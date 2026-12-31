// Prove SSH identity and --ssh advertisement through all CLI/daemon pairings.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"subscale/harness/sys"

	"golang.org/x/crypto/ssh"
	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_hostinfo", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshHostinfo)})
}

// sshPolicySetup starts control with an empty SSH policy, which each scenario fills in.
func sshPolicySetup(r *scenarioRun) error {
	r.t.control.SSHPolicy = &tailcfg.SSHPolicy{}
	return nil
}

func sshFileKeys(n *node) ([]string, error) {
	dir := filepath.Join(n.dir, "ssh")
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("key directory mode: %v %v", st, err)
	}
	var keys []string
	for _, typ := range []string{"rsa", "ecdsa", "ed25519"} {
		path := filepath.Join(dir, "ssh_host_"+typ+"_key")
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 {
			return nil, fmt.Errorf("key file mode: %v %v", st, err)
		}
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		key, err := ssh.ParsePrivateKey(pem)
		if err != nil {
			return nil, err
		}
		keys = append(keys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey()))))
	}
	return keys, nil
}

func sshAdvertisement(ctx context.Context, t *topology, nodes []*node, on bool, expected [][]string) error {
	return sys.WaitFor(ctx, func() (bool, error) {
		for i, n := range nodes {
			own, ok := t.controlNode(n)
			if !ok {
				return false, nil
			}
			want := expected[i]
			if !on {
				want = nil
			}
			if !reflect.DeepEqual(own.Hostinfo.SSH_HostKeys().AsSlice(), want) {
				return false, nil
			}
			out, stderr, code, err := nodes[1-i].cli(ctx, "status", "--json")
			if err != nil || code != 0 {
				return false, fmt.Errorf("status: %v %d %s", err, code, stderr)
			}
			var status struct{ Peer map[string]json.RawMessage }
			if err := json.Unmarshal([]byte(out), &status); err != nil {
				return false, err
			}
			found := false
			for _, raw := range status.Peer {
				var p struct {
					HostName string
					Keys     []string `json:"sshHostKeys"`
				}
				if err := json.Unmarshal(raw, &p); err != nil {
					return false, err
				}
				if p.HostName == n.hostname() {
					found = reflect.DeepEqual(p.Keys, want)
					if on && strings.Index(string(raw), `"sshHostKeys"`) > strings.Index(string(raw), `"InNetworkMap"`) {
						return false, fmt.Errorf("sshHostKeys must precede InNetworkMap, as in ipnstate.PeerStatus")
					}
				}
			}
			if !found {
				return false, nil
			}
			code, body, err := nodes[1-i].localAPIRequest(ctx, "GET", fmt.Sprintf("/localapi/v0/peer-by-id?id=%d", own.ID), "")
			var peer tailcfg.Node
			if err != nil || code != 200 || json.Unmarshal([]byte(body), &peer) != nil {
				return false, fmt.Errorf("peer passthrough: %d %s %v", code, body, err)
			}
			if !reflect.DeepEqual(peer.Hostinfo.SSH_HostKeys().AsSlice(), want) {
				return false, nil
			}
			_ = n
		}
		return true, nil
	})
}

func sshHostinfo(r scenarioRun) error {
	nodes := r.nodes
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	expected := make([][]string, len(nodes))
	if err := sshAdvertisement(ctx, r.t, nodes, false, expected); err != nil {
		return err
	}
	for _, n := range nodes {
		if _, err := os.Stat(filepath.Join(n.dir, "ssh")); !os.IsNotExist(err) {
			return fmt.Errorf("keys generated with --ssh off: %v", err)
		}
	}
	// One peer loads Go PKCS#8 fixtures; the other generates new keys readable by Go.
	dir := filepath.Join(nodes[0].dir, "ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, typ := range []string{"rsa", "ecdsa", "ed25519"} {
		b, err := os.ReadFile(sys.RepoFile("test/testdata/ssh/" + typ + ".pem"))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "ssh_host_"+typ+"_key"), b, 0600); err != nil {
			return err
		}
	}
	for step, on := range []bool{true, false, true} {
		for _, n := range nodes {
			out, stderr, code, err := n.cli(ctx, "set", fmt.Sprintf("--ssh=%t", on))
			if err != nil || code != 0 {
				return fmt.Errorf("set --ssh: %v %d %s %s", err, code, out, stderr)
			}
		}
		for i, n := range nodes {
			keys, err := sshFileKeys(n)
			if err != nil {
				return err
			}
			if expected[i] != nil && !reflect.DeepEqual(keys, expected[i]) {
				return fmt.Errorf("host keys changed")
			}
			expected[i] = keys
		}
		if err := sshAdvertisement(ctx, r.t, nodes, on, expected); err != nil {
			return err
		}
		r.record(fmt.Sprintf("ssh.step%d", step), map[string]any{"enabled": on,
			"types": []string{"ssh-rsa", "ecdsa-sha2-nistp256", "ssh-ed25519"}, "files": "PKCS8,0600;directory,0700",
			"hostinfo-status-passthrough": "equal"})
	}
	return nil
}
