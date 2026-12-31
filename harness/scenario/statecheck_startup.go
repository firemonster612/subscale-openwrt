// Check that a failed daemon start leaves its network namespace clean, and run the
// startup checks of other files.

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
)

func init() { command.Register("startupcheck", startupcheck) }

func startupcheck(ctx context.Context, _ []string) error {
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	fmt.Printf("artifacts: %s\n", dir)
	return errors.Join(
		checkSocketBlocked(ctx, filepath.Join(dir, "invalid-socket")),
		checkUDPExhausted(ctx, filepath.Join(dir, "udp-exhausted-ref"), refPair),
		checkUDPExhausted(ctx, filepath.Join(dir, "udp-exhausted-ours"), oursPair),
		checkBadStateFiles(ctx, dir),
	)
}

// checkSocketBlocked starts our daemon with a regular file where the LocalAPI socket's
// directory should be, and checks that the start fails and leaves the file alone.
func checkSocketBlocked(ctx context.Context, dir string) error {
	const contents = "keep this file\n"
	var blocker string
	n, err := runFailedStart(ctx, dir, oursPair, "localapi: listen ", func(n *node) error {
		blocker = filepath.Join(n.dir, "blocked")
		n.daemonArgs = []string{"--socket=" + filepath.Join(blocker, "sock")}
		return os.WriteFile(blocker, []byte(contents), 0600)
	})
	if err != nil {
		return err
	}
	info, err := os.Lstat(blocker)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%s: blocking file must remain a regular file, lstat: %v", blocker, err)
	}
	got, err := os.ReadFile(blocker)
	if err != nil || string(got) != contents {
		return fmt.Errorf("%s: blocking file content = %q, %v; want %q", blocker, got, err, contents)
	}
	_, err = n.memoryReport()
	return err
}

// checkUDPExhausted starts impl's daemon on a TUN in a namespace whose one local
// port is taken, so magicsock cannot bind any UDP port and the start fails.
func checkUDPExhausted(ctx context.Context, dir string, impl pairing) error {
	const port = 41641
	var held net.PacketConn
	defer func() {
		if held != nil {
			held.Close()
		}
	}()
	n, err := runFailedStart(ctx, dir, impl, "address already in use", func(n *node) error {
		if err := sys.Sysctl(ctx, n.netns(), fmt.Sprintf("net.ipv4.ip_local_port_range=%d %d", port, port)); err != nil {
			return err
		}
		var err error
		held, err = listenUDPInNetns(n.netns(), port)
		return err
	})
	if err != nil {
		return err
	}
	_, err = n.memoryReport()
	return err
}

// runFailedStart creates a node in a fresh namespace, lets prepare set it up,
// runs impl's daemon until it exits, and checks that it failed with diagnostic
// in its log and left the namespace's rules and links as they were.
func runFailedStart(ctx context.Context, dir string, impl pairing, diagnostic string, prepare func(*node) error) (*node, error) {
	n, err := newNode(0, dir)
	if err != nil {
		return nil, err
	}
	deleteNetns, err := sys.AddNetns(ctx, n.netns())
	if err != nil {
		return nil, err
	}
	defer deleteNetns()
	before, err := startupNetwork(ctx, n)
	if err != nil {
		return nil, err
	}
	if err := prepare(n); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	code, err := n.runToExit(runCtx, impl)
	if err != nil || code != 1 {
		return nil, fmt.Errorf("%s: daemon exit = %d, %v; want 1", dir, code, err)
	}
	log, err := os.ReadFile(n.log.Name())
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(log), diagnostic) {
		return nil, fmt.Errorf("%s: missing %q in daemon log", dir, diagnostic)
	}
	after, err := startupNetwork(ctx, n)
	if err != nil {
		return nil, err
	}
	if after != before {
		return nil, fmt.Errorf("%s: network state changed after failed startup\nbefore:\n%safter:\n%s", dir, before, after)
	}
	return n, nil
}

// listenUDPInNetns binds UDP port on every IPv4 address of network namespace ns.
func listenUDPInNetns(ns string, port int) (conn net.PacketConn, err error) {
	err = sys.InNetnsThread(ns, func() error {
		conn, err = net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", port))
		return err
	})
	return conn, err
}

func startupNetwork(ctx context.Context, n *node) (string, error) {
	var snapshot strings.Builder
	for _, args := range [][]string{{"ip", "rule", "show"}, {"ip", "-6", "rule", "show"}, {"ip", "-o", "link", "show"}} {
		out, err := inspectNetns(ctx, n, args...)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&snapshot, "%v\n%s", args, out)
	}
	return snapshot.String(), nil
}
