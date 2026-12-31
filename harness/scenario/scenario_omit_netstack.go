// Compare userspace startup with netstack omitted.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	register(scenarioDef{name: "omit-netstack", nodes: 1, byName: true, run: standaloneRun(runOmittedNetstack)})
}

func runOmittedNetstack(ctx context.Context, impl pairing, out string, lines *strings.Builder) error {
	t, err := newTopology(ctx, 1)
	if err != nil {
		return err
	}
	defer t.close()
	n, err := newNode(0, out)
	if err != nil {
		return err
	}
	n.state, n.userspace = "mem:", true
	if err := n.launch(ctx, impl); err != nil {
		return err
	}
	defer n.stop()
	select {
	case <-n.done:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Second):
		return fail("omitted netstack accepted userspace startup")
	}
	log, err := os.ReadFile(filepath.Join(out, "node0.log"))
	if err != nil {
		return err
	}
	const diagnostic = "getLocalBackend error: userspace-networking support is not compiled in to this binary"
	if !strings.Contains(string(log), diagnostic) {
		return fail("omitted netstack missing diagnostic: %s", log)
	}
	fmt.Fprintf(lines, "daemon.exit: %d\ndaemon.error: %s\n", n.cmd.ProcessState.ExitCode(), diagnostic)
	if n.cmd.ProcessState.ExitCode() != 1 {
		return fail("omitted netstack exit must be 1")
	}
	if impl.daemon != oursImpl {
		return nil
	}
	report, err := n.finishMemory()
	return errors.Join(err, os.WriteFile(filepath.Join(out, "rss.txt"), []byte(report), 0644))
}
