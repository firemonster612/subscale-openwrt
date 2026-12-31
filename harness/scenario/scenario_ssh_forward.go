// Exercise TCP, stream-local and agent forwarding with one OpenSSH connection.

package scenario

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_forward", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshForward)})
}

func sshForward(r scenarioRun) error {
	ctx, cancel := context.WithTimeout(r.ctx, 40*time.Second)
	defer cancel()
	server, client := r.nodes[0], r.nodes[1]
	action := &tailcfg.SSHAction{Accept: true, AllowLocalPortForwarding: true, AllowRemotePortForwarding: true, AllowAgentForwarding: true}
	r.t.control.SetSSHPolicy(sshPolicyFor(map[string]string{"session-user": "root"}, action))
	if err := enableSSH(ctx, r.t, r.nodes); err != nil {
		return err
	}
	ip, err := server.ipv4(ctx)
	if err != nil {
		return err
	}
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	local, _, stopLocal, err := startReady(sys.InNetns(ctx, server.netns(), self, "dial-echo"))
	if err != nil {
		return err
	}
	defer stopLocal()
	reverse, _, stopReverse, err := startReady(sys.InNetns(ctx, client.netns(), self, "dial-echo"))
	if err != nil {
		return err
	}
	defer stopReverse()
	unixDir, err := os.MkdirTemp("/tmp", "subscale-ssh-")
	if err != nil {
		return err
	}
	defer os.Remove(unixDir)
	socket, reverseSocket := filepath.Join(unixDir, "local"), filepath.Join(unixDir, "reverse")
	defer os.Remove(reverseSocket)
	stopUnix, err := sshForwardSocketEcho(socket)
	if err != nil {
		return err
	}
	defer stopUnix()
	sock, stopAgent, err := sshForwardAgent(ctx, client)
	if err != nil {
		return err
	}
	defer stopAgent()
	const localBind, reverseBind, unixBind = "127.0.0.1:32101", "127.0.0.1:32102", "127.0.0.1:32103"
	// Each echo process takes one connection, so give the Unix listener its own TCP target.
	unixReverse, _, stopUnixReverse, err := startReady(sys.InNetns(ctx, client.netns(), self, "dial-echo"))
	if err != nil {
		return err
	}
	defer stopUnixReverse()
	cmd := openSSHCommand(ctx, client, "-oLogLevel=ERROR", "-oExitOnForwardFailure=yes",
		"-A", "-L", localBind+":"+strings.TrimSpace(local), "-R", reverseBind+":"+strings.TrimSpace(reverse),
		"-L", unixBind+":"+socket, "-R", reverseSocket+":"+strings.TrimSpace(unixReverse),
		"-l", "session-user", ip, "ssh-add -l && echo ready && cat >/dev/null")
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	line, output, stop, err := startReady(cmd)
	if err != nil {
		return fmt.Errorf("forwarding session: %v %q %s", err, line, &stderr)
	}
	defer stop()
	ready, err := output.ReadString('\n')
	if err != nil || ready != "ready\n" || !strings.Contains(line, "(ED25519)") {
		return fmt.Errorf("agent forwarding: %v, %q %q", err, line, ready)
	}
	if err := sshForwardEcho(client, "tcp4", localBind); err != nil {
		return fmt.Errorf("local forward: %w", err)
	}
	if err := sshForwardEcho(server, "tcp4", reverseBind); err != nil {
		return fmt.Errorf("reverse forward: %w", err)
	}
	if err := sshForwardEcho(client, "tcp4", unixBind); err != nil {
		return fmt.Errorf("local stream-local forward: %w", err)
	}
	if err := sshForwardEcho(server, "unix", reverseSocket); err != nil {
		return fmt.Errorf("reverse stream-local forward: %w", err)
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("end forwarding session: %v %s", err, &stderr)
	}
	text, code, err := runOpenSSH(ctx, client, "-oLogLevel=ERROR", "-oExitOnForwardFailure=yes",
		"-R", "0.0.0.0:32102:"+strings.TrimSpace(reverse), "-l", "session-user", ip, "true")
	if err != nil || code != 255 || !strings.Contains(text, "remote port forwarding failed") {
		return fmt.Errorf("non-loopback reverse forward: %v exit %d: %s", err, code, text)
	}
	r.record("forwarding", "agent identity, local and reverse TCP and Unix echo, non-loopback bind denied")
	return nil
}

func sshForwardSocketEcho(path string) (func() error, error) {
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	go func() {
		if c, err := listener.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	return listener.Close, nil
}

func sshForwardAgent(ctx context.Context, client *node) (string, func(), error) {
	sock, key := filepath.Join(client.dir, "agent.sock"), filepath.Join(client.dir, "agent-key")
	if out, err := sys.InNetns(ctx, client.netns(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("ssh-keygen: %w %s", err, out)
	}
	cmd := sys.InNetns(ctx, client.netns(), "ssh-agent", "-D", "-a", sock)
	_, _, stop, err := startReady(cmd)
	if err != nil {
		return "", nil, err
	}
	add := sys.InNetns(ctx, client.netns(), "ssh-add", key)
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := add.CombinedOutput(); err != nil {
		stop()
		return "", nil, fmt.Errorf("ssh-add: %w %s", err, out)
	}
	return sock, stop, nil
}

func sshForwardEcho(n *node, network, address string) error {
	return sys.InNetnsThread(n.netns(), func() error {
		conn, err := net.DialTimeout(network, address, 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		msg := strings.Repeat("forwarded\n", 1024)
		if _, err := io.WriteString(conn, msg); err != nil {
			return err
		}
		if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			return err
		}
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != msg {
			return fmt.Errorf("echo: %v, got %d bytes, want %d", err, len(got), len(msg))
		}
		return nil
	})
}
