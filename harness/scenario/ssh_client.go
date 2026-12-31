// Build OpenSSH commands and prepare nodes for the SSH scenarios.

package scenario

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func openSSHCommand(ctx context.Context, client *node, args ...string) *exec.Cmd {
	base := []string{"ssh", "-F", "/dev/null", "-cchacha20-poly1305@openssh.com", "-oBatchMode=yes",
		"-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null"}
	return sys.InNetns(ctx, client.netns(), append(base, args...)...)
}

func runOpenSSH(ctx context.Context, client *node, args ...string) (string, int, error) {
	out, err := openSSHCommand(ctx, client, args...).CombinedOutput()
	code, err := processExitCode(err)
	return string(out), code, err
}

func probeSSH(ctx context.Context, client *node, ip, user string, options ...string) (string, int, error) {
	args := append([]string{"-oConnectTimeout=5"}, options...)
	text, code, err := runOpenSSH(ctx, client, append(args, "-l", user, ip, "true")...)
	if !slices.Contains(options, "-v") {
		text = withoutKnownHostsWarning(text)
	}
	return text, code, err
}

func withoutKnownHostsWarning(text string) string {
	var lines []string
	for line := range strings.SplitSeq(text, "\n") {
		if !strings.HasPrefix(line, "Warning: Permanently added '") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

func enableSSH(ctx context.Context, t *topology, nodes []*node, extra ...string) error {
	args := append([]string{"set", "--ssh=true"}, extra...)
	for _, n := range nodes {
		_, stderr, code, err := n.cli(ctx, args...)
		if err != nil || code != 0 {
			return fmt.Errorf("enable SSH: %v %d %s", err, code, stderr)
		}
		if _, ok := t.controlNode(n); !ok {
			return fmt.Errorf("SSH policy destination not registered")
		}
	}
	return nil
}

// sshPolicyFor applies the supplied action to every source for these local users.
func sshPolicyFor(users map[string]string, action *tailcfg.SSHAction, acceptEnv ...string) *tailcfg.SSHPolicy {
	return &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
		Principals: []*tailcfg.SSHPrincipal{{Any: true}}, SSHUsers: users, Action: action, AcceptEnv: acceptEnv,
	}}}
}
