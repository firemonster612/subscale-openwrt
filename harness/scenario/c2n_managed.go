// Exercise hardware posture and the opt-in remote LocalAPI over c2n.

package scenario

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"tailscale.com/health"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

const c2nDMIPath = "firmware/dmi/tables/DMI"

func c2nPostureSetup(r *scenarioRun, n *node) error {
	if n.index != 0 {
		return nil
	}
	root := filepath.Join(n.dir, "firmware")
	tables := filepath.Join(root, "dmi", "tables")
	if err := os.MkdirAll(tables, 0755); err != nil {
		return err
	}
	var dmi []byte
	for i, serial := range []string{" fixture-product ", "fixture-board", "fixture-case"} {
		// SMBIOS types 1, 2 and 3 share the one-based serial string index at byte 7.
		dmi = append(dmi, byte(i+1), 8, byte(i), 0, 0, 0, 0, 2)
		dmi = append(dmi, "manufacturer\x00"+serial+"\x00\x00"...)
	}
	// Unused structures push the end marker past 64 KiB.
	record := [255 + 2]byte{126, 255}
	for range 260 {
		dmi = append(dmi, record[:]...)
	}
	dmi = append(dmi, 127, 4, 0, 0, 0, 0)
	if err := os.WriteFile(filepath.Join(n.dir, c2nDMIPath), dmi, 0644); err != nil {
		return err
	}
	entry := [24]byte{'_', 'S', 'M', '3', '_', 0, 24, 3, 0, 0, 1}
	binary.LittleEndian.PutUint32(entry[12:], uint32(len(dmi)))
	for _, b := range entry {
		entry[5] -= b
	}
	if err := os.WriteFile(filepath.Join(tables, "smbios_entry_point"), entry[:], 0644); err != nil {
		return err
	}
	n.launcher = []string{"unshare", "--mount", "sh", "-ec", `
		mount --bind "$1" /sys/firmware
		shift
		exec "$@"
	`, "sh", root}
	return sys.IP(r.ctx, "-n", n.netns(), "link", "set", "dev", "eth0", "address", "02:00:00:00:00:42")
}

func c2nManaged(r scenarioRun, n *node, k key.NodePublic) error {
	const posture = "/posture/identity"
	const prefs = "/remoteapi/localapi/v0/prefs"
	const localHost = "local-tailscaled.sock"
	steps := []struct {
		set  []string
		req  c2nCase
		code int
	}{
		{nil, c2nCase{name: "posture-disabled", method: "GET", target: posture + "?hwaddrs=true"}, 200},
		{nil, c2nCase{name: "remote-disabled", method: "GET", target: prefs, host: localHost}, 403},
		{[]string{"--posture-checking", "--remote-config"}, c2nCase{
			name: "posture-serials", method: "GET", target: posture,
		}, 200},
		{nil, c2nCase{name: "posture-hwaddrs", method: "GET", target: posture + "?hwaddrs=true"}, 200},
		{nil, c2nCase{name: "remote-foreign", method: "GET", target: prefs}, 403},
		{nil, c2nCase{name: "remote-prefs", method: "GET", target: prefs, host: localHost}, 200},
		{nil, c2nCase{name: "remote-edit-prefs", method: "PATCH", target: prefs, host: localHost,
			body: `{"PostureChecking":false,"PostureCheckingSet":true}`}, 200},
		{nil, c2nCase{name: "posture-after-remote-edit", method: "GET", target: posture}, 200},
		{nil, remoteCase("remote-state-write", "POST", "dev-set-state-store?key=c2n-probe&value=probe"), 401},
		{nil, remotePost("remote-serve-path", "serve-config",
			`{"Web":{"node0.example.com:443":{"Handlers":{"/":{"Path":"/var/empty"}}}}}`), 401},
		{nil, remotePost("remote-serve-unix", "serve-config",
			`{"Web":{"node0.example.com:443":{"Handlers":{"/":{"Proxy":"unix:/run/example.sock"}}}}}`), 401},
	}
	for _, step := range steps {
		if len(step.set) > 0 {
			_, stderr, code, err := n.cli(r.ctx, append([]string{"set"}, step.set...)...)
			if err != nil || code != 0 {
				return fmt.Errorf("enable posture and remote config: exit %d, %s, %v", code, stderr, err)
			}
			if err := sys.WaitFor(r.ctx, func() (bool, error) {
				node := r.t.control.Node(k)
				return node != nil && node.Hostinfo.Valid() && node.Hostinfo.RemoteConfig(), nil
			}); err != nil {
				return fmt.Errorf("wait for Hostinfo.RemoteConfig: %w", err)
			}
		}
		got, err := c2nSend(r.ctx, r.t, k, step.req)
		if err != nil {
			return fmt.Errorf("c2n %s: %w", step.req.name, err)
		}
		if got["status"] != step.code {
			return fmt.Errorf("c2n %s: want HTTP %d, got %v", step.req.name, step.code, got)
		}
		r.record("c2n."+step.req.name, got)
		if step.req.name == "posture-hwaddrs" {
			if err := c2nPostureWarning(r, n, k); err != nil {
				return err
			}
		}
	}
	return c2nRemoteFiles(r, n, k)
}

func c2nPostureWarning(r scenarioRun, n *node, k key.NodePublic) error {
	dmi := filepath.Join(n.dir, c2nDMIPath)
	fixture, err := os.ReadFile(dmi)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dmi, []byte{1, 8, 0}, 0644); err != nil {
		return err
	}
	req := c2nCase{method: "GET", target: "/posture/identity"}
	bad, reqErr := c2nSend(r.ctx, r.t, k, req)
	if err := errors.Join(reqErr, os.WriteFile(dmi, fixture, 0644)); err != nil {
		return err
	}
	r.record("c2n.posture-corrupt-dmi", bad)
	for _, want := range []bool{true, false} {
		out, err := c2nSend(r.ctx, r.t, k, c2nCase{method: "GET", target: "/debug/health"})
		if err != nil {
			return err
		}
		var state health.State
		if err := json.Unmarshal([]byte(out["body"].(string)), &state); err != nil {
			return fmt.Errorf("decode posture warning: %w", err)
		}
		warning, present := state.Warnings["posture-checking-serial-collection-failed"]
		if present != want {
			return fmt.Errorf("posture serial warning present = %v, want %v", present, want)
		}
		r.record("c2n.posture-serial-warning", warning.Text)
		if want {
			if _, err := c2nSend(r.ctx, r.t, k, req); err != nil {
				return err
			}
		}
	}
	return nil
}
