// Log one node in with an auth key read from a file, then record status, ip and control.

package scenario

import (
	"os"
	"path/filepath"
	"strings"
)

const upAuthKey = "tskey-auth-up-status"

func init() {
	register(scenarioDef{name: "up-status", nodes: 1, setup: func(r *scenarioRun) error {
		r.t.control.RequireAuthKey = upAuthKey
		return nil
	}, upArgs: upAuthKeyFile, run: bodyRun(upStatus)})
}

// upAuthKeyFile passes the key through a file, with the whitespace the CLI trims.
func upAuthKeyFile(_ *scenarioRun, n *node) ([]string, error) {
	path := filepath.Join(n.dir, "auth-key")
	if err := os.WriteFile(path, []byte(" "+upAuthKey+"\n"), 0600); err != nil {
		return nil, err
	}
	return []string{"--auth-key=file:" + path, "--host-routes=true"}, nil
}

func upStatus(r scenarioRun) error {
	raw, err := r.command(r.nodes[0], "status", "--json")
	if err != nil {
		return err
	}
	status, err := decodeStatus(raw)
	if err != nil {
		return err
	}
	r.record("node0.health", status.Health)
	ip, err := r.command(r.nodes[0], "ip", "-4")
	if err != nil {
		return err
	}
	for _, args := range [][]string{
		{"ip", "--assert=" + strings.TrimSpace(ip)},
		{"ip", "--assert=192.0.2.1"},
		{"status", "--self=false"},
	} {
		if err := recordCLI(r, r.nodes[0], args...); err != nil {
			return err
		}
	}
	return recordControl(r)
}
