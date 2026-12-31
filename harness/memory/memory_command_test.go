// Exec and exit stops must cover immediate exits and preserve daemon signals.

package memory

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestMemoryCommand(t *testing.T) {
	for _, target := range []string{"/bin/true", "/bin/sleep"} {
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `exec "$@"`, "launcher", target, "30")
			memory, wait, err := StartCommand(cmd, target)
			if err != nil {
				t.Fatal(err)
			}
			if target == "/bin/sleep" {
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
			}
			err = wait()
			if target == "/bin/true" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
					t.Fatalf("signal was not delivered: %v", err)
				}
			}
			usage, err := memory.Finish()
			if err != nil || usage.Check() != nil || usage.VMHWM == 0 {
				t.Fatalf("missing target exit memory: %s: %v", usage, err)
			}
		})
	}
}

func TestMemoryCommandLauncherExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 1")
	_, _, err := StartCommand(cmd, "/bin/true")
	if err == nil {
		t.Fatal("launcher exit accepted as target exec")
	}
}
