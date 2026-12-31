// Drive PTY resize, environment filtering, flow control and concurrent sessions.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"subscale/harness/memory"
	"time"

	"subscale/harness/command"

	"golang.org/x/crypto/ssh"
)

func init() {
	command.RegisterInternal("ssh-session-client", func(ctx context.Context, args []string) error {
		if len(args) != 5 {
			return fmt.Errorf("ssh-session-client requires IP, daemon PID, memory artifact path and LocalAPI socket")
		}
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(args[1], "22"))
		if err != nil {
			return err
		}
		defer raw.Close()
		if err := raw.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
			return err
		}
		cfg := &ssh.ClientConfig{User: "session-user", HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Config: ssh.Config{Ciphers: []string{"chacha20-poly1305@openssh.com"}}}
		conn, chans, requests, err := ssh.NewClientConn(raw, args[1], cfg)
		if err != nil {
			return err
		}
		c := ssh.NewClient(conn, chans, requests)
		defer c.Close()
		if err := sshEnvSession(c); err != nil {
			return err
		}
		if err := sshPTYSession(c); err != nil {
			return err
		}
		return sshConcurrentSessions(ctx, c, args[2], args[3], args[4])
	})
}

func sshExit(err error, code int) error {
	var exit *ssh.ExitError
	if (code == 0 && err == nil) || (errors.As(err, &exit) && exit.ExitStatus() == code) {
		return nil
	}
	return fmt.Errorf("wanted exit %d: %v", code, err)
}

func sshEnvSession(c *ssh.Client) error {
	s, err := c.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	for key, value := range map[string]string{"SAFE_VALUE": "accepted", "UNSAFE_VALUE": "rejected", "LD_PRELOAD": "/missing.so",
		"LANG": "C", "LC_ALL": "/missing"} {
		if err := s.Setenv(key, value); err != nil {
			return err
		}
	}
	out, err := s.CombinedOutput(`printf '%s:%s:%s:%s:%s:%s:%s:%s\n' "$SAFE_VALUE" "$UNSAFE_VALUE" "$LD_PRELOAD" "$LANG" "$LC_ALL" "$USER" "$LOGNAME" "$SHELL"`)
	if err != nil || string(out) != "accepted:::C::root:root:/bin/bash\n" {
		return fmt.Errorf("environment: %v %q", err, out)
	}
	fmt.Println("env: accepted, filtered, defaults and mapped user")
	return nil
}

func sshPTYSession(c *ssh.Client) error {
	s, err := c.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 0, ssh.TTY_OP_ISPEED: 9600, ssh.TTY_OP_OSPEED: 9600}); err != nil {
		return err
	}
	input, err := s.StdinPipe()
	if err != nil {
		return err
	}
	output, err := s.StdoutPipe()
	if err != nil {
		return err
	}
	if err := s.Shell(); err != nil {
		return err
	}
	r := bufio.NewReader(output)
	var startup strings.Builder
	for startup.Len() < 16384 {
		b, err := r.ReadByte()
		if err != nil {
			return fmt.Errorf("PTY startup: %v wait=%v output=%q", err, s.Wait(), startup.String())
		}
		startup.WriteByte(b)
		if strings.HasSuffix(startup.String(), "# ") {
			break
		}
	}
	if err := s.WindowChange(40, 100); err != nil {
		return err
	}
	// Tailscale v1.104.7 applies window-change asynchronously, without a reply.
	const ptyProbe = "until [ \"$(stty size)\" = '40 100' ]; do :; done; printf '__SIZE__'; stty size; printf '__SPEED__'; stty speed; printf '__TERM__%s\\n' \"$TERM\"; exit 3\n"
	if _, err := io.WriteString(input, ptyProbe); err != nil {
		return err
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if err := sshExit(s.Wait(), 0); err != nil {
		return err
	}
	if !bytes.Contains(out, []byte("__SIZE__40 100\r\n")) || !bytes.Contains(out, []byte("__TERM__xterm\r\n")) ||
		!bytes.Contains(out, []byte("__SPEED__38400\r\n")) {
		return fmt.Errorf("PTY resize/TERM: %q", out)
	}
	fmt.Println("pty: shell, terminal modes, 40x100 resize, TERM, login exit 0")
	return nil
}

func sshConcurrentSessions(ctx context.Context, c *ssh.Client, pidText, memoryPath, socket string) error {
	started := time.Now()
	sessions := make([]*ssh.Session, 2)
	outputs := make([]*bufio.Reader, 2)
	inputs := make([]io.WriteCloser, 2)
	for i := range sessions {
		s, err := c.NewSession()
		if err != nil {
			return err
		}
		sessions[i] = s
		defer s.Close()
		// More bytes than the server's receive window, then more than its peer window.
		input, err := s.StdinPipe()
		if err != nil {
			return err
		}
		inputs[i] = input
		defer input.Close()
		stdout, err := s.StdoutPipe()
		if err != nil {
			return err
		}
		outputs[i] = bufio.NewReader(stdout)
		if err := s.Start("echo ready; wc -c; head -c 3000000 /dev/zero"); err != nil {
			return err
		}
		ready, err := outputs[i].ReadString('\n')
		if err != nil || ready != "ready\n" {
			return fmt.Errorf("child readiness: %v %q", err, ready)
		}
	}
	if socket != "" {
		api := newLocalAPIClient(socket)
		defer api.transport.CloseIdleConnections()
		code, body, err := api.request(ctx, "GET", "/localapi/v0/metrics", "")
		if err != nil || code != 200 {
			return fmt.Errorf("SSH metrics: %d: %v", code, err)
		}
		if !strings.Contains(body, "# TYPE ssh_active_sessions gauge\n") ||
			!strings.Contains(body, "\nssh_active_sessions 2\n") {
			return fmt.Errorf("SSH metrics: two live sessions were not counted")
		}
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil {
		return err
	}
	executable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return err
	}
	sampler := memory.Watch(pid, executable)
	defer sampler.Finish()
	payload := strings.Repeat("x", 256*1024)
	for _, input := range inputs {
		if _, err := io.WriteString(input, payload); err != nil {
			return err
		}
		if err := input.Close(); err != nil {
			return err
		}
	}
	for i, s := range sessions {
		out, err := io.ReadAll(outputs[i])
		if err != nil {
			return err
		}
		if err := s.Wait(); err != nil {
			return fmt.Errorf("session %d after %s, stdout %d bytes: %v; transport: %v", i, time.Since(started), len(out), err, c.Wait())
		}
		if len(out) != 3000007 || !bytes.HasPrefix(out, []byte("262144\n")) {
			return fmt.Errorf("flow control: session %d got %d bytes", i, len(out))
		}
	}
	usage, err := sampler.Finish()
	if err != nil {
		return err
	}
	report := fmt.Sprintf("RssAnon: %d kB\nVmHWM: %d kB\nPrivate_Clean: 0 kB\nPrivate_Dirty: %d kB\n", usage.RSSAnon, usage.VMHWM, usage.PrivateRSS)
	if err := os.WriteFile(memoryPath, []byte(report), 0600); err != nil {
		return err
	}
	fmt.Println("concurrent: two sessions, input backpressure and output window refill")
	return nil
}
