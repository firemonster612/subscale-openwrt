// Exercise reference SSH and raw LocalAPI dial with both nc implementations.

package scenario

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_cli", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshCLI)})
}

func sshCLI(r scenarioRun) error {
	nodes := r.nodes
	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	r.ctx = ctx
	if err := enableSSH(ctx, r.t, nodes, "--accept-dns=false"); err != nil {
		return err
	}
	r.t.control.SetSSHPolicy(sshCheckPolicy(&tailcfg.SSHAction{Accept: true}))
	for i, client := range nodes {
		ip, err := nodes[1-i].ipv4(ctx)
		if err != nil {
			return fmt.Errorf("SSH address: %v", err)
		}
		if err := dialUDP(ctx, client, nodes[1-i], ip); err != nil {
			return err
		}
		if err := dialCapacity(ctx, client, ip); err != nil {
			return err
		}
		for _, impl := range []string{"ref", "ours"} {
			binary, err := sys.ImplBinary(impl, "tailscale")
			if err != nil {
				return err
			}
			dir := filepath.Join(client.dir, "cli-"+impl)
			if err := os.MkdirAll(dir, 0755); err != nil {
				return err
			}
			link := filepath.Join(dir, "tailscale")
			if err := os.Symlink(binary, link); err != nil {
				return err
			}
			binary = link
			{
				cmd := sys.InNetns(ctx, client.netns(), append([]string{binary}, client.cliArgs("ssh", "session-user@"+ip, "echo batch8; exit 3")...)...)
				out, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 3 || string(out) != "batch8\n" {
					return fmt.Errorf("%s CLI SSH: %v output=%q", impl, err, out)
				}
				r.record(fmt.Sprintf("node%d.%s.ssh", i, impl), commandOutput{Output: string(out), Exit: exit.ExitCode()})
			}
			if err := ncBanner(ctx, client, binary, ip); err != nil {
				return err
			}
			r.record(fmt.Sprintf("node%d.%s.nc", i, impl), "SSH-2.0-Tailscale; exit 0")
			if err := ncSSH(ctx, client, binary, nodes[1-i].hostname()); err != nil {
				return err
			}
			r.record(fmt.Sprintf("node%d.%s.nc-exec", i, impl), "1048576 stdout bytes; 262144 stdin bytes; exit 7")
			if err := ncEcho(ctx, client, binary); err != nil {
				return err
			}
			r.record(fmt.Sprintf("node%d.%s.nc-direct", i, impl), "5120 echoed bytes; exit 0")
			if err := sshArgv(r, client, binary, impl, ip); err != nil {
				return err
			}
		}
	}
	if err := sshDisabled(r); err != nil {
		return err
	}
	for i, client := range nodes {
		ip, err := nodes[1-i].ipv4(ctx)
		if err != nil {
			return fmt.Errorf("dial peer address: %v", err)
		}
		if err := dialUnacceptedRoute(ctx, r.t, client, nodes[1-i]); err != nil {
			return err
		}
		if err := dialHTTP(r, client, ip); err != nil {
			return err
		}
	}
	return nil
}

func ncSSH(ctx context.Context, client *node, binary, host string) error {
	proxy := fmt.Sprintf("ProxyCommand \"%s\" --socket=\"%s\" nc %%h %%p", binary, client.socket())
	cmd := openSSHCommand(ctx, client, "-oLogLevel=ERROR",
		"-o", proxy, "session-user@"+host, "head -c 1048576 /dev/zero; wc -c; exit 7")
	cmd.Stdin = strings.NewReader(strings.Repeat("x", 262144))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 || string(out) != strings.Repeat("\x00", 1048576)+"262144\n" {
		return fmt.Errorf("nc SSH flow: %v stdout=%d bytes", err, len(out))
	}
	return nil
}

func ncBanner(ctx context.Context, client *node, binary, ip string) error {
	argv := append([]string{"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", binary}, client.cliArgs("nc", ip, "22")...)
	cmd := sys.InNetns(ctx, client.netns(), argv...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	line, readErr := bufio.NewReader(out).ReadString('\n')
	in.Close()
	err = cmd.Wait()
	if readErr != nil || line != "SSH-2.0-Tailscale\r\n" || err != nil || stderr.Len() != 0 {
		return fmt.Errorf("nc banner: read=%v wait=%v line=%q stderr=%s", readErr, err, line, &stderr)
	}
	return nil
}
