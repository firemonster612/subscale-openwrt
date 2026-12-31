// Package sys runs the programs the harness drives inside the dev container:
// the daemons and CLIs under test, the C check binaries, and commands inside
// network namespaces. It also owns artifact directories and condition polling.
package sys

import (
	"context"
	"time"

	"golang.org/x/sys/unix"
)

// WaitFor polls check every 100 ms until it reports ready or an error, or ctx ends.
func WaitFor(ctx context.Context, check func() (bool, error)) error {
	return waitFor(ctx, check, time.NewTicker(100*time.Millisecond), 0)
}

// WaitForDelay waits delay after each unsuccessful check. Delay must be positive.
func WaitForDelay(ctx context.Context, check func() (bool, error), delay time.Duration) error {
	return waitFor(ctx, check, time.NewTicker(delay), delay)
}

func waitFor(ctx context.Context, check func() (bool, error), ticker *time.Ticker, delay time.Duration) error {
	defer ticker.Stop()
	for {
		ready, err := check()
		if err != nil || ready {
			return err
		}
		if delay > 0 {
			ticker.Reset(delay)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Exited reports whether child pid has exited, leaving it for its owner's Wait.
func Exited(pid int) bool {
	var info unix.Siginfo
	err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
	return err == nil && info.Signo != 0
}
