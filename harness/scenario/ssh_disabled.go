// Check both wrappers when the peer stops advertising SSH.

package scenario

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"subscale/harness/sys"
)

func sshDisabled(r scenarioRun) error {
	// OpenSSH 10.0p2's EOF/EPIPE diagnostic races its ProxyCommand's failure.
	sshDir := filepath.Join("/root", ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host *\n  LogLevel QUIET\n"), 0600); err != nil {
		return err
	}
	for _, n := range r.nodes {
		_, stderr, code, err := n.cli(r.ctx, "set", "--ssh=false")
		if err != nil || code != 0 {
			return fmt.Errorf("disable SSH: %v %d %s", err, code, stderr)
		}
	}
	for i, client := range r.nodes {
		var ip string
		if err := sys.WaitFor(r.ctx, func() (bool, error) {
			st, err := client.status(r.ctx)
			if err != nil {
				return false, err
			}
			for _, p := range st.Peer {
				if len(p.SSHHostKeys) != 0 {
					return false, nil
				}
				if len(p.TailscaleIPs) != 0 {
					ip = p.TailscaleIPs[0]
				}
			}
			return ip != "", nil
		}); err != nil {
			return err
		}
		for _, impl := range []string{"ref", "ours"} {
			binary := filepath.Join(client.dir, "cli-"+impl, "tailscale")
			cmd := sys.InNetns(r.ctx, client.netns(), append([]string{binary}, client.cliArgs("ssh", "session-user@"+ip, "true")...)...)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 255 || !strings.Contains(string(out), "connection refused") {
				return fmt.Errorf("disabled SSH: %v %q", err, out)
			}
			r.record(fmt.Sprintf("node%d.%s.ssh-disabled", i, impl), commandOutput{Exit: exit.ExitCode(), Output: string(out)})
		}
	}
	return nil
}
