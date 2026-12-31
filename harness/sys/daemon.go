// The command line and environment every daemon under test gets (README.md,
// "Daemon and CLI contract").

package sys

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// DaemonSpec is the contract command line of one daemon.
type DaemonSpec struct {
	Dir   string // its state directory, LocalAPI socket and logs
	State string // the --state value; "" means Dir/state
	TUN   string // the --tun value; "" leaves out the flag, so the daemon picks its default
	Port  int    // the UDP port; 0 asks the kernel for one
}

// Flags returns the daemon's flags, in the contract's order.
func (s DaemonSpec) Flags() []string {
	state := s.State
	if state == "" {
		state = filepath.Join(s.Dir, "state")
	}
	flags := []string{"--state=" + state, "--statedir=" + s.Dir, "--socket=" + DaemonSocket(s.Dir)}
	if s.TUN != "" {
		flags = append(flags, "--tun="+s.TUN)
	}
	return append(flags, fmt.Sprintf("--port=%d", s.Port))
}

// DaemonEnv returns this process's environment with the contract's variables for a
// daemon in dir added. dir must hold the empty file "env", so the daemon loads no
// host environment file.
func DaemonEnv(dir string) []string {
	return append(os.Environ(), "TS_NO_LOGS_NO_SUPPORT=true", "TS_LOGS_DIR="+dir,
		"TS_DEBUG_ENV_FILE="+filepath.Join(dir, "env"), "TS_ASSUME_NETWORK_UP_FOR_TEST=1",
		"TS_PANIC_IF_HIT_MAIN_CONTROL=1", "TS_DISABLE_PORTMAPPER=1")
}

// DaemonSocket is the LocalAPI socket of the daemon whose directory is dir.
func DaemonSocket(dir string) string {
	return filepath.Join(dir, "tailscaled.sock")
}

// DaemonCommand returns an unstarted tailscaled, binary, that keeps its state,
// socket and logs in dir and uses TUN device tun. It creates dir's empty env
// file.
func DaemonCommand(ctx context.Context, binary, dir, tun string) (*exec.Cmd, error) {
	if err := os.WriteFile(filepath.Join(dir, "env"), nil, 0o600); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, binary, DaemonSpec{Dir: dir, TUN: tun}.Flags()...)
	cmd.Env = DaemonEnv(dir)
	return cmd, nil
}

// WaitSocket waits until the daemon has created its socket at path.
func WaitSocket(ctx context.Context, path string) error {
	return WaitFor(ctx, func() (bool, error) {
		_, err := os.Stat(path)
		return err == nil, nil
	})
}
