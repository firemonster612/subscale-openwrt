// A namespace helper may retire an OS thread that previously launched a daemon.
package scenario

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"subscale/harness/sys"
)

func TestNodeSurvivesLauncherThreadExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	index := os.Getpid() + 100000
	ns := fmt.Sprintf("tsn%d", index)
	deleteNetns, err := sys.AddNetns(ctx, ns)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteNetns()
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "node-thread-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	var n *node
	var launchErr error
	thread := make(chan int)
	launched := make(chan struct{})
	var launch func()
	launch = func() {
		// Like EnableUDPGROForwarding, return without unlocking to retire the thread.
		runtime.LockOSThread()
		// Go parks its initial thread instead of exiting it. Hold it while
		// another thread launches the daemon, so retirement is deterministic.
		if unix.Gettid() == os.Getpid() {
			defer runtime.UnlockOSThread()
			go launch()
			<-launched
			return
		}
		n, launchErr = startNode(ctx, index, oursPair, dir)
		thread <- unix.Gettid()
		close(launched)
	}
	go launch()
	tid := <-thread
	if launchErr != nil {
		t.Fatal(launchErr)
	}
	defer n.stop()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		_, err := os.Stat(fmt.Sprintf("/proc/self/task/%d", tid))
		return os.IsNotExist(err), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := n.ready(ctx); err != nil {
		t.Fatal(err)
	}
	_, stderr, code, err := n.cli(ctx, "status", "--json")
	if err != nil || code != 0 {
		t.Fatalf("daemon did not survive its launcher's thread: exit=%d error=%v stderr=%s", code, err, stderr)
	}
}

// A scenario's daemon arguments survive a fixed port and a launcher in front.
func TestDaemonArgvKeepsEveryOption(t *testing.T) {
	n := &node{dir: "/n", tun: "ts0", port: defaultDaemonPort, userspace: true,
		launcher: []string{"wrap", "--"}, daemonArgs: []string{"--last"}}
	want := []string{"wrap", "--", "/n/tailscaled", "--state=/n/state", "--statedir=/n",
		"--socket=/n/tailscaled.sock", "--tun=userspace-networking", "--port=41641", "--last"}
	if got := n.daemonArgv(); !slices.Equal(got, want) {
		t.Fatalf("daemonArgv() = %q, want %q", got, want)
	}
}
