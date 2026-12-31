// Exercise the SSH subsystem with an OpenSSH SFTP transfer under a mapped account.

package scenario

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"subscale/harness/memory"
	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_sftp", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshSFTP)})
}

func sshSFTP(r scenarioRun) error {
	ctx, cancel := context.WithTimeout(r.ctx, 40*time.Second)
	defer cancel()
	server, client := r.nodes[0], r.nodes[1]
	r.t.control.SetSSHPolicy(sshPolicyFor(map[string]string{"session-user": "nobody"}, &tailcfg.SSHAction{Accept: true}))
	if err := enableSSH(ctx, r.t, r.nodes); err != nil {
		return err
	}
	ip, err := server.ipv4(ctx)
	if err != nil {
		return err
	}
	dir := filepath.Join(server.dir, "sftp")
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	if err := os.Chown(dir, 65534, 65534); err != nil {
		return err
	}
	source, dest, remote := filepath.Join(client.dir, "source"), filepath.Join(client.dir, "download"), filepath.Join(dir, "upload")
	data := bytes.Repeat([]byte("SFTP\x00\xff\n"), 150000)
	if err := os.WriteFile(source, data, 0600); err != nil {
		return err
	}
	cmd := sys.InNetns(ctx, client.netns(), "sftp", "-F", "/dev/null", "-b", "-", "-q", "-c", "chacha20-poly1305@openssh.com",
		"-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null", "-oConnectTimeout=5", "session-user@"+ip)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	pid := server.cmd.Process.Pid
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return err
	}
	sampler := memory.Watch(pid, exe)
	defer sampler.Finish()
	if _, err := fmt.Fprintf(in, "put %q %q\nls -1 %q\nget %q %q\n", source, remote, dir, remote, dest); err != nil {
		return err
	}
	transferCtx, cancelTransfer := context.WithTimeout(ctx, 15*time.Second)
	defer cancelTransfer()
	if err := sys.WaitFor(transferCtx, func() (bool, error) {
		st, err := os.Stat(dest)
		return err == nil && st.Size() == int64(len(data)), nil
	}); err != nil {
		_ = in.Close()
		return fmt.Errorf("SFTP transfer: %v, client: %v\n%s", err, cmd.Wait(), &output)
	}
	if server.impl.daemon == oursImpl {
		if err := sshSFTPChildMemory(pid); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(in, "bye\n"); err != nil {
		return err
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("SFTP: %v\n%s", err, &output)
	}
	download, err := os.ReadFile(dest)
	if err != nil {
		return err
	}
	st, err := os.Stat(remote)
	if err != nil {
		return err
	}
	if !bytes.Equal(download, data) || st.Sys().(*syscall.Stat_t).Uid != 65534 ||
		!strings.Contains(output.String(), "\n"+remote+"\n") {
		return fmt.Errorf("SFTP byte, ownership or listing mismatch\n%s", &output)
	}
	usage, err := sampler.Finish()
	if err != nil {
		return err
	}
	if server.impl.daemon == oursImpl {
		fmt.Printf("%s: SFTP daemon: %s\n", server.dir, usage)
		if err := usage.Check(); err != nil {
			return err
		}
	}
	r.record("sftp", "put, ls, get and mapped ownership")
	return nil
}

func sshSFTPChildMemory(pid int) error {
	children, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	if err != nil {
		return err
	}
	for _, child := range strings.Fields(string(children)) {
		status, err := os.ReadFile("/proc/" + child + "/status")
		if err != nil || !bytes.HasPrefix(status, []byte("Name:\tsftp-server\n")) {
			continue
		}
		usage, err := memory.ParseStatus(string(status))
		if err != nil {
			return err
		}
		fmt.Printf("SFTP child after transfer: RssAnon %d kB; VmHWM %d kB\n", usage.RSSAnon, usage.VMHWM)
		return nil
	}
	return fmt.Errorf("no live sftp-server child for daemon %d", pid)
}
