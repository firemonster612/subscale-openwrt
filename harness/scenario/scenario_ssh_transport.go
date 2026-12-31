// Exercise tailnet SSH with real OpenSSH clients in peer namespaces.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"

	"golang.org/x/crypto/ssh"
	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_reject", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshRejectChecks.run)},
		scenarioDef{name: "ssh_transport", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshTransportChecks.run)})
	command.RegisterInternal("ssh-unsupported", func(ctx context.Context, args []string) error {
		if len(args) < 2 || len(args) > 3 {
			return fmt.Errorf("ssh-unsupported requires address and optionally basic")
		}
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", args[1])
		if err != nil {
			return err
		}
		defer raw.Close()
		cfg := &ssh.ClientConfig{User: "root", HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Config: ssh.Config{Ciphers: []string{"chacha20-poly1305@openssh.com"}, RekeyThreshold: 256}}
		conn, channels, requests, err := ssh.NewClientConn(raw, args[1], cfg)
		if err != nil {
			return err
		}
		c := ssh.NewClient(conn, channels, requests)
		defer c.Close()
		for i := 0; i < 16; i++ {
			ok, _, err := c.SendRequest("keepalive@openssh.com", true, make([]byte, 256))
			if err != nil || ok {
				return fmt.Errorf("keepalive/rekey: accepted=%t %v", ok, err)
			}
		}
		_, _, err = c.OpenChannel("subscale-unsupported", nil)
		var failure *ssh.OpenChannelError
		if !errors.As(err, &failure) || failure.Reason != ssh.UnknownChannelType || failure.Message != "unsupported channel type" {
			return fmt.Errorf("channel rejection: %v", err)
		}
		if len(args) == 3 {
			if err := basicSSHRequests(c); err != nil {
				return err
			}
		}
		fmt.Printf("%d:%s\n", failure.Reason, failure.Message)
		return nil
	})
}

func basicSSHRequests(c *ssh.Client) error {
	const loopback, path = "127.0.0.1", "/tmp/subscale-ssh-test.sock"
	tcp := ssh.Marshal(struct {
		Host string
		Port uint32
	}{loopback, 22})
	unix := ssh.Marshal(struct{ Path string }{path})
	for _, v := range []struct {
		name string
		data []byte
	}{
		{"direct-tcpip", append(tcp, tcp...)},
		{"direct-streamlocal@openssh.com", append(unix, make([]byte, 8)...)},
	} {
		_, _, err := c.OpenChannel(v.name, v.data)
		var failure *ssh.OpenChannelError
		if !errors.As(err, &failure) || failure.Reason != ssh.UnknownChannelType || failure.Message != "unsupported channel type" {
			return fmt.Errorf("%s channel rejection: %v", v.name, err)
		}
	}
	for _, v := range []struct {
		name string
		data []byte
	}{
		{"tcpip-forward", tcp},
		{"streamlocal-forward@openssh.com", unix},
	} {
		ok, data, err := c.SendRequest(v.name, true, v.data)
		if err != nil || ok || len(data) != 0 {
			return fmt.Errorf("%s global rejection: accepted=%t payload=%q err=%v", v.name, ok, data, err)
		}
	}
	s, err := c.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	ok, err := s.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"}))
	if err != nil || ok {
		return fmt.Errorf("sftp subsystem rejection: accepted=%t err=%v", ok, err)
	}
	ok, err = s.SendRequest("auth-agent-req@openssh.com", true, nil)
	if err != nil || !ok {
		return fmt.Errorf("agent request: accepted=%t err=%v", ok, err)
	}
	return s.Run(`test -z "$SSH_AUTH_SOCK"`)
}

type sshTransportCheck int

const (
	sshRejectChecks sshTransportCheck = iota
	sshTransportChecks
)

func (checks sshTransportCheck) run(r scenarioRun) error {
	nodes := r.nodes
	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	if err := enableSSH(ctx, r.t, nodes); err != nil {
		return err
	}
	for i, server := range nodes {
		client := nodes[1-i]
		ip, err := server.ipv4(ctx)
		if err != nil {
			return fmt.Errorf("SSH address: %v", err)
		}
		tests := []struct {
			label, banner string
			policy        *tailcfg.SSHPolicy
		}{
			{"no-rule", "tailscale: tailnet policy does not permit you to SSH to this node\n", &tailcfg.SSHPolicy{}},
			{
				"wrong-user",
				"tailscale: tailnet policy does not permit you to SSH as user \"root\"\n",
				&tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
					Principals: []*tailcfg.SSHPrincipal{{Any: true}},
					SSHUsers:   map[string]string{"other": "root"},
					Action:     &tailcfg.SSHAction{Accept: true},
				}}},
			},
			{
				"reject",
				"policy says no\n",
				&tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
					Principals: []*tailcfg.SSHPrincipal{{Any: true}},
					Action:     &tailcfg.SSHAction{Reject: true, Message: "policy says no\n"},
				}}},
			},
			{
				"reject-default",
				"tailscale: access denied",
				&tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{Principals: []*tailcfg.SSHPrincipal{{Any: true}}, Action: &tailcfg.SSHAction{Reject: true}}}},
			},
		}
		if checks == sshRejectChecks {
			for _, test := range tests {
				r.t.control.SetSSHPolicy(test.policy)
				var text string
				var exit int
				err := sys.WaitFor(ctx, func() (bool, error) {
					var err error
					text, exit, err = probeSSH(ctx, client, ip, "root")
					return strings.HasPrefix(text, test.banner), err
				})
				if err != nil {
					return fmt.Errorf("%s SSH: %v: %s", test.label, err, text)
				}
				if exit != 255 {
					return fmt.Errorf("SSH reject exit %d: %s", exit, text)
				}
				r.record(fmt.Sprintf("node%d.%s", i, test.label), cliError{Stderr: text, Exit: exit})
			}
			continue
		}
		basic := server.impl.daemon == oursImpl && os.Getenv("SUBSCALE_TEST_BASIC_SSH") == "1"
		policy := sshPolicyFor(map[string]string{"*": "root"}, &tailcfg.SSHAction{
			Accept: true, AllowAgentForwarding: basic, AllowLocalPortForwarding: basic, AllowRemotePortForwarding: basic,
		})
		r.t.control.SetSSHPolicy(policy)
		var text string
		var exit int
		if err := sys.WaitFor(ctx, func() (bool, error) {
			var err error
			text, exit, err = probeSSH(ctx, client, ip, "root", "-v")
			return strings.Contains(text, "Authenticated to "), err
		}); err != nil {
			return fmt.Errorf("SSH accept: %v: %s", err, text)
		}
		if err := os.WriteFile(filepath.Join(server.dir, "ssh-v.txt"), []byte(text), 0600); err != nil {
			return err
		}
		for _, expected := range []string{"kex: algorithm: mlkem768x25519-sha256", "resetting send seqnr", "resetting read seqnr",
			"cipher: chacha20-poly1305@openssh.com"} {
			if !strings.Contains(text, expected) {
				return fmt.Errorf("missing %q: %s", expected, text)
			}
		}
		if exit != 0 {
			return fmt.Errorf("session true: exit %d: %s", exit, text)
		}
		result, err := unsupportedSSHChannel(ctx, client, ip, basic)
		if err != nil {
			return err
		}
		r.record(fmt.Sprintf("node%d.transport", i),
			map[string]any{"kex": "mlkem768x25519-sha256", "strict": true, "cipher": "chacha20-poly1305@openssh.com", "unsupported-channel": result})
	}
	return nil
}

func unsupportedSSHChannel(ctx context.Context, client *node, ip string, basic bool) (string, error) {
	self, err := sys.HarnessBinary()
	if err != nil {
		return "", err
	}
	// The Go helper runs inside the peer namespace, just like OpenSSH.
	args := []string{self, "ssh-unsupported", net.JoinHostPort(ip, "22")}
	if basic {
		args = append(args, "basic")
	}
	cmd := sys.InNetns(ctx, client.netns(), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("unsupported channel: %v %s", err, out)
	}
	return strings.TrimSpace(string(out)), nil
}
