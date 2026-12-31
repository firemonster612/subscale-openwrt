// Start, drive and stop one daemon and its CLI inside a node's network namespace.

package scenario

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

// defaultDaemonPort is tailscaled's own default UDP port, which the firmware keeps.
const defaultDaemonPort = 41641

type node struct {
	index   int
	impl    pairing
	dir     string
	cmd     *exec.Cmd
	started time.Time
	log     *os.File
	done    chan struct{}
	err     error
	state   string
	memory  *memory.Monitor
	// memoryReports has a line per sampled daemon lifetime that has ended, and
	// memoryErr the sampling failures and our daemons' ceiling failures among them.
	memoryReports strings.Builder
	memoryErr     error
	ceiling       memory.Ceiling
	desktopMemory bool
	env           []string
	// tun is the daemon's --tun value, "ts0" unless a scenario changes it; "" leaves
	// out the flag. userspace replaces it with userspace networking.
	tun       string
	userspace bool
	// port is the daemon's UDP port; 0 asks the kernel for one.
	port       int
	daemonArgs []string
	// daemonFlags, if set, replace the contract flags entirely.
	daemonFlags   []string
	defaultSocket bool
	// launcher, if set, is a command line that prepares the daemon's mount namespace
	// and then runs the daemon's command line, which follows it.
	launcher []string
	// afterLogin runs after each up or login command, whatever its exit status.
	afterLogin func(context.Context) error
}

// newNode creates node i's directory under out, with the empty file every
// daemon's TS_DEBUG_ENV_FILE names. The directory must not exist yet.
func newNode(i int, out string) (*node, error) {
	n := &node{index: i, dir: filepath.Join(out, fmt.Sprintf("node%d", i)), tun: "ts0"}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	if err := os.Mkdir(n.dir, 0o755); err != nil {
		return nil, err
	}
	return n, os.WriteFile(filepath.Join(n.dir, "env"), nil, 0o600)
}

// startNode creates node i under out and launches impl's daemon with the
// standard flags. The caller still waits for ready.
func startNode(ctx context.Context, i int, impl pairing, out string) (*node, error) {
	n, err := newNode(i, out)
	if err != nil {
		return nil, err
	}
	return n, n.launch(ctx, impl)
}

// omits reports whether the node's daemon build leaves out feature tag, a reference
// ts_omit_ tag without its prefix. A scenario asks the build, never the behaviour
// under test, so a daemon that wrongly refuses a feature still fails.
func (n *node) omits(tag string) (bool, error) {
	return sys.DaemonOmits(n.impl.daemon.String(), tag)
}

// netns names the network namespace the node runs in.
func (n *node) netns() string { return netnsName(n.index) }

func (n *node) socket() string {
	if n.defaultSocket {
		return "/var/run/tailscale/tailscaled.sock"
	}
	return sys.DaemonSocket(n.dir)
}

func (n *node) cliArgs(args ...string) []string {
	if n.defaultSocket {
		return args
	}
	return append([]string{"--socket=" + n.socket()}, args...)
}

func (n *node) cliArgv(args ...string) []string {
	return append([]string{filepath.Join(n.dir, "tailscale")}, n.cliArgs(args...)...)
}

func (n *node) cliCommand(ctx context.Context, uid uint32, args ...string) *exec.Cmd {
	argv := n.cliArgv(args...)
	if uid != 0 {
		argv = append([]string{"setpriv", fmt.Sprintf("--reuid=%d", uid), fmt.Sprintf("--regid=%d", uid), "--clear-groups"}, argv...)
	}
	return sys.InNetns(ctx, n.netns(), argv...)
}

// launch starts impl's daemon on the node's directory, which may hold state
// from an earlier daemon. The node must not be running.
func (n *node) launch(ctx context.Context, impl pairing) error {
	n.impl, n.done, n.err = impl, make(chan struct{}), nil
	// ready() waits for the socket file, so drop one an earlier daemon left.
	if err := os.Remove(n.socket()); err != nil && !os.IsNotExist(err) {
		return err
	}
	for name, which := range map[string]implementation{"tailscale": impl.cli, "tailscaled": impl.daemon} {
		binary, err := sys.ImplBinary(which.String(), name)
		if err != nil {
			return err
		}
		if name == "tailscaled" && which == oursImpl {
			profile, err := memory.DaemonProfile(binary)
			if err != nil {
				return err
			}
			n.ceiling = profile.Ceiling()
			if n.desktopMemory && profile == memory.MaxProfile {
				n.ceiling = memory.Desktop
			}
		}
		link := filepath.Join(n.dir, name)
		if err := os.Remove(link); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Symlink(binary, link); err != nil {
			return err
		}
	}
	log, err := os.OpenFile(filepath.Join(filepath.Dir(n.dir), fmt.Sprintf("node%d.log", n.index)), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	n.log = log
	n.cmd = sys.InNetns(ctx, n.netns(), n.daemonArgv()...)
	if strings.HasPrefix(n.state, "mem:") {
		// Keep sockets and harness artifacts outside the directory under test.
		n.cmd.Dir = filepath.Join(n.dir, "scratch")
		if err := os.Mkdir(n.cmd.Dir, 0o700); err != nil {
			log.Close()
			return err
		}
	}
	n.cmd.Env = append(sys.DaemonEnv(n.dir), n.env...)
	n.cmd.Stdout, n.cmd.Stderr = log, log
	// Pdeathsig follows the creating thread, which namespace helpers retire.
	// The command context and stop own process cleanup.
	n.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	n.memory = nil
	wait := n.cmd.Wait
	if impl.daemon == oursImpl {
		n.memory, wait, err = memory.StartCommand(n.cmd, filepath.Join(n.dir, "tailscaled"))
	} else {
		err = n.cmd.Start()
	}
	if err != nil {
		log.Close()
		return err
	}
	n.started = time.Now()
	go func() {
		n.err = wait()
		fmt.Fprintf(log, "harness: %s daemon pid=%d exited: %v\n", time.Now().Format(time.RFC3339Nano), n.cmd.Process.Pid, n.err)
		close(n.done)
	}()
	return nil
}

// daemonArgv is the daemon's command line inside its namespace: the launcher, if
// any, then tailscaled with the contract flags (or daemonFlags) and daemonArgs.
func (n *node) daemonArgv() []string {
	flags := n.daemonFlags
	if flags == nil {
		spec := sys.DaemonSpec{Dir: n.dir, State: n.state, TUN: n.tun, Port: n.port}
		if n.userspace {
			spec.TUN = "userspace-networking"
		}
		flags = spec.Flags()
	}
	argv := append(slices.Clone(n.launcher), filepath.Join(n.dir, "tailscaled"))
	argv = append(argv, flags...)
	return append(argv, n.daemonArgs...)
}

// start launches impl's daemon on the node's directory and waits for its socket.
// A daemon that does not get ready is stopped.
func (n *node) start(ctx context.Context, impl pairing) error {
	if err := n.launch(ctx, impl); err != nil {
		return err
	}
	if err := n.ready(ctx); err != nil {
		n.stop()
		return err
	}
	return nil
}

// runToExit runs a daemon that is expected to exit without becoming ready.
func (n *node) runToExit(ctx context.Context, impl pairing) (int, error) {
	if err := n.launch(ctx, impl); err != nil {
		return 0, err
	}
	defer n.stop()
	select {
	case <-n.done:
		return processExitCode(n.err)
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// restart stops the daemon, recording its memory as stop does, and starts
// impl's daemon on the same directory.
func (n *node) restart(ctx context.Context, impl pairing) error {
	n.stop()
	return n.start(ctx, impl)
}

// stop ends the daemon with SIGTERM, then SIGKILL after two seconds. It first
// records a sampled daemon's memory, so every lifetime reaches memoryReport.
func (n *node) stop() {
	_, _ = n.finishMemory()
	select {
	case <-n.done:
	default:
		_ = n.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-n.done:
		case <-time.After(2 * time.Second):
			_ = n.cmd.Process.Kill()
			<-n.done
		}
	}
	n.log.Close()
}

// kill ends the daemon with SIGKILL, so it restores nothing on its way out.
func (n *node) kill() error {
	_, _ = n.finishMemory()
	if err := n.cmd.Process.Kill(); err != nil {
		return err
	}
	<-n.done
	return n.log.Close()
}

// cli retains exit status separately from execution failures and stderr.
func (n *node) cli(ctx context.Context, args ...string) (string, string, int, error) {
	return n.cliAs(ctx, 0, args...)
}

// cliAs changes credentials after entering the network namespace.
func (n *node) cliAs(ctx context.Context, uid uint32, args ...string) (string, string, int, error) {
	stdout, stderr, code, err := n.runCLI(ctx, uid, args)
	if err == nil && n.afterLogin != nil && isLogin(args) {
		err = n.afterLogin(ctx)
	}
	return stdout, stderr, code, err
}

// isLogin reports whether args run tailscale up or login.
func isLogin(args []string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a == "up" || a == "login"
		}
	}
	return false
}

func (n *node) runCLI(ctx context.Context, uid uint32, args []string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := n.cliCommand(ctx, uid, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return stdout.String(), stderr.String(), -1, ctx.Err()
	}
	code, err := processExitCode(err)
	return stdout.String(), stderr.String(), code, err
}

func processExitCode(err error) (int, error) {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

func (n *node) ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		select {
		case <-n.done:
			return false, fail("node%d daemon exited: %v", n.index, n.err)
		default:
		}
		_, err := os.Stat(n.socket())
		return err == nil, nil
	})
}

func (n *node) ipv4(ctx context.Context) (string, error) {
	stdout, stderr, code, err := n.cli(ctx, "ip", "-4")
	if err != nil || code != 0 {
		return "", fail("node%d ip -4: exit %d: %v: %s", n.index, code, err, stderr)
	}
	return strings.TrimSpace(stdout), nil
}
