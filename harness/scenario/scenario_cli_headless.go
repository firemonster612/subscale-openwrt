// Compare headless CLI and LocalAPI outcomes, including the runtime-specific responses.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "cli-headless", nodes: 1, run: idleRun(cliHeadless), line: rawLine})
}

func cliHeadless(r scenarioRun) error {
	n := r.nodes[0]
	for _, args := range [][]string{
		{"configure", "systray"}, {"configure", "systray", "--enable-startup=other"},
		{"configure", "flash-appliance"}, {"configure", "flash-appliance", "--disk=/dev/uts-missing-disk"},
		{"configure", "pve-appliance"}, {"configure", "jetkvm"},
		{"debug", "ts2021", "--force-port=42"}, {"debug", "--profile-seconds=1"},
		{"update", "--track=bogus"}, {"update", "--version=bad"}, {"update", "--version=1.104.7", "--track=stable"},
		{"update", "--dry-run", "--version=1.104.7-ERR-BuildInfo"},
		{"update", "--dry-run", "--version=1.104.7"},
		{"update", "--dry-run", "--version=2.104.7"},
		{"update", "--yes", "--version=1.104.7-ERR-BuildInfo"},
	} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	args := []string{"update", "--yes", "--version=2.104.7"}
	out, stderr, code, err := n.cliAs(r.ctx, 65534, args...)
	if err != nil {
		return err
	}
	r.record("headless.update-unprivileged", cliResult{Args: args, Exit: code, Stdout: out, Stderr: stderr})
	for _, c := range []struct{ method, path string }{
		{"GET", "update/progress"}, {"POST", "update/progress"}, {"GET", "update/install"},
		{"POST", "debug-bus-events"}, {"POST", "debug-bus-graph"}, {"POST", "debug-bus-queues"},
	} {
		code, body, err := n.localAPIRequest(r.ctx, c.method, "/localapi/v0/"+c.path, "")
		if err != nil {
			return err
		}
		r.record("headless.api", localAPIStatus{Method: c.method, Path: c.path, Status: code, Body: body})
	}
	if err := headlessHostinfo(r, n); err != nil {
		return err
	}
	if err := headlessRuntime(r, n); err != nil {
		return err
	}
	if err := headlessStreaming(r, n); err != nil {
		return err
	}
	if err := headlessStartup(r, n); err != nil {
		return err
	}

	// A POST to the reference can download and install a tarball. Its safe
	// method and idle progress are compared above.
	if n.impl.daemon == oursImpl {
		code, body, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/update/install", "")
		if err != nil || code != 202 || body != "" {
			return fmt.Errorf("update/install: %d %q: %v", code, body, err)
		}
		progress, err := n.localAPI(r.ctx, "/localapi/v0/update/progress")
		if err != nil || !strings.Contains(progress, `"status":"UpdateFailed","message":"unsupported operation"`) {
			return fmt.Errorf("update/progress after request: %s %v", progress, err)
		}
	}
	return nil
}

func headlessStartup(r scenarioRun, n *node) error {
	config := filepath.Join(n.dir, "config")
	args := n.cliArgv("configure", "systray", "--enable-startup=systemd")
	cmd := sys.InNetns(r.ctx, n.netns(), append([]string{"/usr/bin/env", "PATH=" + n.dir}, args...)...)
	cmd.Env = append(cmd.Environ(), "XDG_CONFIG_HOME="+config)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("install systemd startup: %w: %s", err, out)
	}
	path := filepath.Join(config, "systemd/user/tailscale-systray.service")
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("install systemd startup: %w: %s", err, out)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	r.record("headless.systray.startup", struct {
		Output, File string
		Mode         os.FileMode
	}{strings.ReplaceAll(string(out), config, "<config>"),
		strings.ReplaceAll(string(body), n.dir, "<node>"), info.Mode().Perm()})
	// The default headless image has no freedesktop tools. Limit PATH to
	// the node's CLI so this also proves the same fallback on desktops.
	args = n.cliArgv("configure", "systray", "--enable-startup=freedesktop")
	cmd = sys.InNetns(r.ctx, n.netns(), append([]string{"/usr/bin/env", "PATH=" + n.dir}, args...)...)
	cmd.Env = append(cmd.Environ(), "XDG_CONFIG_HOME="+config)
	out, err = cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("freedesktop without desktop tools: %w: %s", err, out)
	}
	r.record("headless.systray.freedesktop", string(out))
	return nil
}

func headlessHostinfo(r scenarioRun, n *node) error {
	out, stderr, code, err := n.cli(r.ctx, "debug", "hostinfo")
	var fields map[string]any
	if err != nil || code != 0 || stderr != "" || json.Unmarshal([]byte(out), &fields) != nil {
		return fmt.Errorf("hostinfo: exit %d, %q, %v, %q", code, stderr, err, out)
	}
	for _, k := range []string{"GoArch", "GoArchVar", "GoVersion"} {
		if _, exists := fields[k]; exists != (n.impl.cli == refImpl) {
			return fmt.Errorf("hostinfo: unexpected presence of %s in %q", k, out)
		}
		delete(fields, k)
	}
	r.record("headless.hostinfo", fields)
	return nil
}

func headlessRuntime(r scenarioRun, n *node) error {
	const noStacks = "feature not included in this build\n"
	const noBus = "event bus not running\n"
	for _, c := range []struct {
		cmd, path, reference, refusal, body string
		status                              int
	}{
		{"daemon-goroutines", "goroutines", "goroutine ", "501 Not Implemented: " + noStacks, noStacks, 501},
		{"daemon-bus-graph", "debug-bus-graph", `"Topics":`, "Preconditions failed: " + noBus, noBus, 412},
		{"daemon-bus-queues", "debug-bus-queues", `"publishQueueDepth":`, "Preconditions failed: " + noBus, noBus, 412},
		{"go-buildinfo", "", `"GoVersion":`, "no Go build info\n", "", 0},
	} {
		out, stderr, code, err := n.cli(r.ctx, "debug", c.cmd)
		if err != nil {
			return err
		}
		if c.path == "" && n.impl.cli == oursImpl || c.path != "" && n.impl.daemon == oursImpl {
			if code != 1 || out != "" || stderr != c.refusal {
				return fmt.Errorf("%s: exit %d, stdout %q, stderr %q", c.cmd, code, out, stderr)
			}
		} else if code != 0 || !strings.Contains(out, c.reference) || stderr != "" {
			return fmt.Errorf("%s did not return its Go runtime diagnostic: exit %d, stderr %q", c.cmd, code, stderr)
		}
		if c.path != "" {
			status, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/"+c.path, "")
			want := 200
			if n.impl.daemon == oursImpl {
				want = c.status
				if body != c.body {
					return fmt.Errorf("%s: unexpected response %q", c.path, body)
				}
			}
			if err != nil || status != want {
				return fmt.Errorf("%s: status %d, wanted %d: %v", c.path, status, want, err)
			}
		}
		r.record("headless.runtime", c.cmd)
	}
	return headlessProfiles(r, n)
}

func headlessProfiles(r scenarioRun, n *node) error {
	for _, flags := range [][]string{{"--cpu-profile=-", "--profile-seconds=-1"}, {"--mem-profile=-"}} {
		out, stderr, code, err := n.cli(r.ctx, append([]string{"debug"}, flags...)...)
		if err != nil {
			return err
		}
		if flags[0] == "--cpu-profile=-" {
			// Drop the wall clock, keeping the CLI's message and both streams.
			r.record("headless.cpu-profile", cliResult{Args: flags, Exit: code, Stdout: out, Stderr: stderr[min(20, len(stderr)):]})
		} else if n.impl.daemon == oursImpl {
			if code != 1 || out != "" || !strings.HasSuffix(stderr, "503 Service Unavailable: not implemented on this platform\n") {
				return fmt.Errorf("mem-profile: exit %d, stderr %q", code, stderr)
			}
		} else if code != 0 || !strings.HasPrefix(out, "\x1f\x8b") {
			return fmt.Errorf("mem-profile: expected a gzip profile, exit %d, stderr %q", code, stderr)
		}
	}
	r.record("headless.runtime", "mem-profile")
	return nil
}

func headlessStreaming(r scenarioRun, n *node) error {
	res, err := n.localAPIClient().stream(r.ctx, "GET", "/localapi/v0/debug-bus-events", nil, nil, 3*time.Second)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	const connected = `{"Event":"[event listener connected]\n"}` + "\n"
	if n.impl.daemon == refImpl {
		buf := make([]byte, len(connected))
		if _, err := io.ReadFull(res.Body, buf); err != nil || res.StatusCode != 200 || string(buf) != connected {
			return fmt.Errorf("bus event stream: %d %q: %v", res.StatusCode, buf, err)
		}
	} else if res.StatusCode != 204 {
		return fmt.Errorf("missing event bus: HTTP %d", res.StatusCode)
	}
	r.record("headless.runtime", "debug-bus-events")

	ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	_, stderr, code, err := n.cli(ctx, "debug", "daemon-bus-events")
	if n.impl.daemon == refImpl {
		if !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("event watch stopped before its deadline: %d %q %v", code, stderr, err)
		}
	} else if err != nil || code != 1 || stderr != "204 No Content\n" {
		return fmt.Errorf("empty event watch: %d %q %v", code, stderr, err)
	}
	r.record("headless.runtime", "daemon-bus-events")
	for _, theme := range []string{"light:nobg", "unknown"} {
		if err := headlessSystray(r, n, theme); err != nil {
			return err
		}
	}
	return nil
}

func headlessSystray(r scenarioRun, n *node, theme string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	args := []string{"systray", "--theme=" + theme}
	cmd := n.cliCommand(ctx, 0, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Env = append(cmd.Environ(), "DISPLAY=", "DBUS_SESSION_BUS_ADDRESS=")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	const noBus = `systray error: failed to connect to DBus: exec: "dbus-launch": executable file not found in $PATH`
	var log []string
	var dbus string
	scanner := bufio.NewScanner(stderr)
	for scanner.Scan() {
		line := timestamp.ReplaceAllString(scanner.Text(), "<time>")
		if strings.HasSuffix(line, " "+noBus) {
			dbus = line
			// Let the reference enter its LocalAPI watch before canceling it.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				return err
			}
			continue
		}
		// D-Bus and menu startup are logged by separate reference goroutines.
		if strings.HasSuffix(line, " exiting") {
			log = append(log, dbus)
		}
		log = append(log, line)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	code, err := processExitCode(cmd.Wait())
	if err != nil || code != 1 {
		return fmt.Errorf("systray exit after SIGTERM: %d, %v", code, err)
	}
	r.record("headless.systray", cliResult{Args: args, Exit: code, Stdout: stdout.String(), Stderr: strings.Join(log, "\n") + "\n"})
	return nil
}
