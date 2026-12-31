// Compare system-SSH argv and known_hosts bytes with the pinned CLI.

package scenario

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"subscale/harness/sys"
)

func sshArgv(r scenarioRun, n *node, binary, impl, ip string) error {
	st, err := n.status(r.ctx)
	if err != nil {
		return err
	}
	var peer *nodePeerStatus
	for _, p := range st.Peer {
		for _, a := range p.TailscaleIPs {
			if a == ip {
				peer = p
			}
		}
	}
	if peer == nil {
		return fmt.Errorf("SSH argv peer missing")
	}
	bin := filepath.Join(n.dir, "ssh-bin")
	config := filepath.Join(n.dir, "config quote\" back\\slash\u00a0\u2028")
	if err := os.MkdirAll(bin, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\nexit 17\n"), 0755); err != nil {
		return err
	}
	known := filepath.Join(config, "tailscale", "ssh_known_hosts")
	socket := filepath.Join(n.dir, "socket quote\" back\\slash")
	if impl == "ref" {
		if err := os.Symlink(n.socket(), socket); err != nil {
			return err
		}
	}
	var before os.FileInfo
	if impl == "ours" {
		before, err = os.Stat(known)
		if err != nil {
			return err
		}
	}
	for _, host := range []string{ip, strings.ToUpper(strings.Split(peer.DNSName, ".")[0]), peer.DNSName, "host.example.invalid"} {
		destination := "session-user@" + ip
		if host == "host.example.invalid" {
			destination = "session-user@" + host
		}
		want := []string{"-o", fmt.Sprintf("UserKnownHostsFile %q", known), "-o", "UpdateHostKeys no",
			"-o", "StrictHostKeyChecking yes", "-o", "CanonicalizeHostname no", "-o",
			fmt.Sprintf("ProxyCommand %q --socket=%q nc %%h %%p", binary, socket), destination, "echo", "a b", "-v", "quote\"back\\slash"}
		debug := host == peer.DNSName
		if debug {
			want = append([]string{"-vvv"}, want...)
		}
		args := []string{binary, "--socket=" + socket, "ssh", "session-user@" + host, "echo", "a b", "-v", "quote\"back\\slash"}
		if debug {
			boundary := strings.Repeat("x", 511) + "\U0001f98a\u00a0"
			args = append(args, boundary)
			want = append(want, boundary)
		}
		if host == ip {
			for i := 0; i < 300; i++ {
				arg := fmt.Sprintf("arg%d", i)
				args = append(args, arg)
				want = append(want, arg)
			}
		}
		cmd := sys.InNetns(r.ctx, n.netns(), args...)
		configEnv := n.dir + "/unused/../" + filepath.Base(config)
		cmd.Env = append(os.Environ(), "PATH="+bin, "XDG_CONFIG_HOME="+configEnv, fmt.Sprintf("TS_DEBUG_SSH_EXEC=%t", debug))
		out, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 17 {
			return fmt.Errorf("SSH argv: %v", err)
		}
		if debug {
			wantLog := fmt.Sprintf("Running: %q, %q ...\n", filepath.Join(bin, "ssh"), append([]string{filepath.Join(bin, "ssh")}, want...))
			if len(exit.Stderr) < 20 || string(exit.Stderr[20:]) != wantLog {
				return fmt.Errorf("SSH debug argv: %q", exit.Stderr)
			}
			if _, err := time.Parse("2006/01/02 15:04:05 ", string(exit.Stderr[:20])); err != nil {
				return err
			}
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if !reflect.DeepEqual(got, want) {
			return fail("SSH argv got %q want %q", got, want)
		}
	}
	if err := checkSSHKnownHosts(n, impl, known, before); err != nil {
		return err
	}
	cmd := sys.InNetns(r.ctx, n.netns(), binary, "--socket="+socket, "ssh", ip)
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(n.dir, "no-ssh"), "XDG_CONFIG_HOME="+config)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || string(out) != "no system 'ssh' command found: exec: \"ssh\": executable file not found in $PATH\n" {
		return fail("missing SSH: %v %q", err, out)
	}
	r.record(fmt.Sprintf("node%d.%s.ssh-argv", n.index, impl), "argv, host resolution, quote escaping, known_hosts and missing ssh match")
	return nil
}

func checkSSHKnownHosts(n *node, impl, known string, before os.FileInfo) error {
	keys, err := os.ReadFile(known)
	if err != nil {
		return err
	}
	oracle := filepath.Join(n.dir, "reference-known-hosts")
	if impl == "ref" {
		if err := os.WriteFile(oracle, keys, 0600); err != nil {
			return err
		}
	} else {
		want, err := os.ReadFile(oracle)
		if err != nil {
			return err
		}
		after, err := os.Stat(known)
		if err != nil {
			return err
		}
		if !bytes.Equal(keys, want) || !before.ModTime().Equal(after.ModTime()) {
			return fail("SSH known_hosts differs or unchanged file rewritten")
		}
	}
	return nil
}
