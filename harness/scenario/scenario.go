// Run one scenario from its definition: topology, daemons, login, body and transcript.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"subscale/harness/memory"
)

// scenarioFailure is a fault of an implementation under test. A variant that returns
// one is FAIL; any other error makes it ERROR (all.go), a fault of the harness.
type scenarioFailure struct{ reason string }

func (e *scenarioFailure) Error() string { return e.reason }

// fail reports what a daemon or CLI under test did wrong: an exit code, reply, file,
// log line or state that differs from what the scenario expects, or one it never
// reached in time. Return a plain error for the harness's own faults: a fixture it
// could not set up, a file it could not write, a command it could not start.
func fail(format string, args ...any) error {
	return &scenarioFailure{fmt.Sprintf(format, args...)}
}

// runScenario runs def with one pairing per node and writes transcript.txt and
// rss.txt under out.
func runScenario(ctx context.Context, def *scenarioDef, impls []pairing, out string) error {
	started := time.Now()
	defer func() {
		fmt.Printf("TIME %s %s %.3fs\n", def.name, pairingList(impls), time.Since(started).Seconds())
	}()
	return withTranscript(out, func(out string, lines *strings.Builder) error {
		if standalone, ok := def.run.(standaloneRun); ok {
			return standalone(ctx, impls[0], out, lines)
		}
		return runNodes(ctx, def, impls, out, lines, stopNodes)
	})
}

// withTranscript runs body in an absolute, existing output directory and writes
// the lines it recorded to transcript.txt, also when body fails.
func withTranscript(out string, body func(out string, lines *strings.Builder) error) (err error) {
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	var lines strings.Builder
	defer func() {
		err = errors.Join(err, os.WriteFile(filepath.Join(out, "transcript.txt"), []byte(lines.String()), 0o644))
	}()
	return body(out, &lines)
}

// runNodes builds def's topology and daemons, then runs its idle body, or logs
// every node in and runs its body.
func runNodes(ctx context.Context, def *scenarioDef, impls []pairing, out string, lines *strings.Builder,
	stop func([]*node, string) error) (err error) {
	t, err := newTopology(ctx, len(impls))
	if err != nil {
		return err
	}
	defer t.close()
	r := &scenarioRun{ctx: ctx, t: t, def: def, name: def.name, out: out}
	body, err := r.prepare()
	if err != nil {
		return err
	}
	r.record = transcriptRecorder(def, out, t.url, lines)
	defer func() { err = errors.Join(err, stop(r.nodes, out)) }()
	if err := r.startNodes(impls); err != nil {
		return err
	}
	if idle, ok := def.run.(idleRun); ok {
		return idle(*r)
	}
	if def.beforeUp != nil {
		if err := def.beforeUp(*r); err != nil {
			return err
		}
	}
	if err := r.upAll(); err != nil {
		return err
	}
	return body(*r)
}

// prepare applies def's setup and its preparedRun, then cuts its blocked pairs'
// direct path. It returns the body to run once the nodes are up, if def has one.
func (r *scenarioRun) prepare() (bodyRun, error) {
	if r.def.setup != nil {
		if err := r.def.setup(r); err != nil {
			return nil, err
		}
	}
	body, _ := r.def.run.(bodyRun)
	if prepared, ok := r.def.run.(preparedRun); ok {
		var err error
		if body, err = prepared(r); err != nil {
			return nil, err
		}
	}
	// Control, DERP and STUN stay reachable on the bridge, so blocked peers meet
	// over DERP or a peer relay.
	for _, pair := range r.def.blocked {
		if err := changeDirectPath(r.ctx, "add", pair[0], pair[1]); err != nil {
			return nil, err
		}
	}
	return body, nil
}

// transcriptRecorder writes one normalized "key: value" line per observation,
// as def's line hook rewrites or drops it.
func transcriptRecorder(def *scenarioDef, out, url string, lines *strings.Builder) func(string, any) {
	norm := newNormalizer(out, url)
	return func(key string, value any) {
		if full, ok := value.(fullCLIResult); ok {
			fmt.Fprintf(lines, "%s: %s\n", key, full.normalize(&norm))
			return
		}
		raw := jsonText(value)
		var text string
		keep := true
		if def.line != nil {
			text, keep = def.line(key, raw, norm.text)
		} else {
			text = norm.text(raw)
		}
		if keep {
			fmt.Fprintf(lines, "%s: %s\n", key, text)
		}
	}
}

// startNodes launches one daemon per pairing and waits until each serves its socket.
func (r *scenarioRun) startNodes(impls []pairing) error {
	for i, impl := range impls {
		if i == 0 && r.def.node0 != nil {
			n, err := r.def.node0(r, impl)
			if err != nil {
				return err
			}
			r.nodes = append(r.nodes, n)
			continue
		}
		if err := r.startNode(i, impl); err != nil {
			return err
		}
	}
	for _, n := range r.nodes {
		if err := n.ready(r.ctx); err != nil {
			r.record(fmt.Sprintf("node%d.daemon", n.index), "not running")
			return err
		}
	}
	return nil
}

func (r *scenarioRun) startNode(i int, impl pairing) error {
	n, err := newNode(i, r.out)
	if err != nil {
		return err
	}
	if r.def.memoryState {
		n.state = "mem:"
	}
	n.userspace, n.daemonArgs = slices.Contains(r.def.userspace, i), r.def.daemonArgs[i]
	n.env = append(n.env, r.nodeEnv...)
	if r.def.prepareNode != nil {
		if err := r.def.prepareNode(r, n); err != nil {
			return err
		}
	}
	if r.def.desktopAtMax && n.level() == "max" {
		n.desktopMemory = true
	}
	if err := n.launch(r.ctx, impl); err != nil {
		return err
	}
	n.afterLogin = r.t.strayNodes
	r.nodes = append(r.nodes, n)
	if r.def.sampleRef && n.memory == nil {
		n.memory = memory.Watch(n.cmd.Process.Pid, filepath.Join(n.dir, "tailscaled"))
	}
	return nil
}

// upAll logs each node in, in order, and waits until it runs with every
// earlier node and the scenario's synthetic peers as peers.
func (r *scenarioRun) upAll() error {
	for _, n := range r.nodes {
		args := loginArgs([]string{"up"}, r.t.url, loginOptions{
			hostname: n.hostname(), acceptDNS: r.def.acceptDNS, netfilter: "off", timeout: 20 * time.Second,
		})
		if r.def.upArgs != nil {
			extra, err := r.def.upArgs(r, n)
			if err != nil {
				return err
			}
			args = append(args, extra...)
		}
		if _, err := r.command(n, args...); err != nil {
			return err
		}
		if err := r.waitRunning(n); err != nil {
			return err
		}
	}
	return nil
}

func (r *scenarioRun) waitRunning(n *node) error {
	return waitPeers(r.ctx, n, 20*time.Second, "Running", func(s nodeStatus) bool {
		return s.BackendState == "Running" && len(s.Peer) == n.index+r.extraPeers
	})
}

// stopNodes stops every daemon and writes out/rss.txt with the memory of each
// daemon lifetime, failing for any of ours over its ceiling.
func stopNodes(nodes []*node, out string) error {
	var rss strings.Builder
	var err error
	for _, n := range nodes {
		n.stop()
		report, memoryErr := n.memoryReport()
		rss.WriteString(report)
		if memoryErr != nil {
			err = errors.Join(err, fail("node%d RSS: %v", n.index, memoryErr))
		}
	}
	return errors.Join(err, os.WriteFile(filepath.Join(out, "rss.txt"), []byte(rss.String()), 0o644))
}
