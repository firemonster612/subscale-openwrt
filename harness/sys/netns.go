// Run commands in network namespaces and change a namespace's settings.

package sys

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/safchain/ethtool"
	"golang.org/x/sys/unix"
)

// IP runs ip(8) to completion and reports its output on failure.
func IP(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %v: %w: %s", args, err, out)
	}
	return nil
}

// AddNetns creates network namespace name and returns its removal, which works even
// after ctx ends.
func AddNetns(ctx context.Context, name string) (func(), error) {
	if err := IP(ctx, "netns", "add", name); err != nil {
		return nil, err
	}
	return func() { _ = IP(context.Background(), "netns", "del", name) }, nil
}

// Sysctl writes settings, each "key=value", in network namespace ns. Docker mounts
// /proc/sys read-only, so sysctl runs with a private proc mount that only it sees.
func Sysctl(ctx context.Context, ns string, settings ...string) error {
	argv := append([]string{"unshare", "--mount-proc", "sysctl", "-qw"}, settings...)
	if out, err := InNetns(ctx, ns, argv...).CombinedOutput(); err != nil {
		return fmt.Errorf("sysctl %v in %s: %w: %s", settings, ns, err, out)
	}
	return nil
}

// InNetns returns an unstarted command that runs argv inside network namespace ns.
func InNetns(ctx context.Context, ns string, argv ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "ip", append([]string{"netns", "exec", ns}, argv...)...)
}

// InNetnsThread runs fn on an OS thread that has entered network namespace ns, so
// the sockets and netlink handles fn opens belong to ns. The thread is never
// returned to the runtime's pool; it exits with fn's goroutine.
func InNetnsThread(ns string, fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		// Never unlocked: the thread exits with this goroutine, netns and all.
		runtime.LockOSThread()
		f, err := os.Open(filepath.Join("/run/netns", ns))
		if err != nil {
			errc <- err
			return
		}
		defer f.Close()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("setns %s: %w", ns, err)
			return
		}
		errc <- fn()
	}()
	return <-errc
}

// EnableUDPGROForwarding turns on rx-udp-gro-forwarding for iface in network
// namespace ns, as `ethtool -K iface rx-udp-gro-forwarding on` would. The
// reference warns when an advertising node's default route interface lacks it.
func EnableUDPGROForwarding(ns, iface string) error {
	return InNetnsThread(ns, func() error {
		e, err := ethtool.NewEthtool()
		if err != nil {
			return err
		}
		defer e.Close()
		return e.Change(iface, map[string]bool{"rx-udp-gro-forwarding": true})
	})
}
