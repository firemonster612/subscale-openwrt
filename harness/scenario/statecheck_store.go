// Check that a state file store.New rejects starts both daemons on an in-memory store
// with the same health warning, and that a missing state directory is created.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"subscale/harness/sys"
)

// badState names a state file case and makes it under a node directory, returning
// the --state path.
type badState struct {
	name string
	make func(dir string) (string, error)
}

func stateFileHolding(contents string) func(string) (string, error) {
	return func(dir string) (string, error) {
		path := filepath.Join(dir, "state")
		return path, os.WriteFile(path, []byte(contents), 0o600)
	}
}

var badStates = []badState{
	{"unparseable", stateFileHolding("not json")},
	{"empty", stateFileHolding("")},
	{"directory", func(dir string) (string, error) {
		path := filepath.Join(dir, "state")
		return path, os.Mkdir(path, 0o700)
	}},
	// The daemons run as root, which reads any mode, so a symlink loop stands for an
	// unreadable file: open fails with an error other than "does not exist".
	{"unreadable", func(dir string) (string, error) {
		path := filepath.Join(dir, "state")
		return path, os.Symlink("state", path)
	}},
	{"missing-parents", func(dir string) (string, error) {
		return filepath.Join(dir, "a", "b", "c", "state"), nil
	}},
}

func checkBadStateFiles(ctx context.Context, dir string) error {
	for _, c := range badStates {
		ref, err := badStateTranscript(ctx, filepath.Join(dir, "state-"+c.name+"-ref"), refPair, c)
		if err != nil {
			return fmt.Errorf("%s: reference: %w", c.name, err)
		}
		ours, err := badStateTranscript(ctx, filepath.Join(dir, "state-"+c.name+"-ours"), oursPair, c)
		if err != nil {
			return fmt.Errorf("%s: ours: %w", c.name, err)
		}
		if ref != ours {
			return fmt.Errorf("%s: transcripts differ\nreference:\n%sours:\n%s", c.name, ref, ours)
		}
		if err := os.WriteFile(filepath.Join(dir, "state-"+c.name+".txt"), []byte(ours), 0o644); err != nil {
			return err
		}
		fmt.Printf("state %s: same on both\n", c.name)
	}
	return nil
}

// badStateTranscript starts impl's daemon on the case's state path and records what the
// log and the CLI show, with the node directory written as NODE.
func badStateTranscript(ctx context.Context, dir string, impl pairing, c badState) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	n, err := newNode(0, dir)
	if err != nil {
		return "", err
	}
	deleteNetns, err := sys.AddNetns(ctx, n.netns())
	if err != nil {
		return "", err
	}
	defer deleteNetns()
	n.userspace = true
	if n.state, err = c.make(n.dir); err != nil {
		return "", err
	}
	if err := n.start(ctx, impl); err != nil {
		return "", err
	}
	var t strings.Builder
	err = writeBadStateViews(ctx, n, &t)
	n.stop()
	if err != nil {
		return "", err
	}
	log, err := os.ReadFile(n.log.Name())
	if err != nil {
		return "", err
	}
	if _, line, ok := strings.Cut(string(log), "store.New failed: "); ok {
		line, _, _ = strings.Cut(line, "\n")
		fmt.Fprintf(&t, "log: store.New failed: %s\n", line)
	}
	if _, err := n.memoryReport(); err != nil {
		return "", err
	}
	return strings.ReplaceAll(t.String(), n.dir, "NODE"), nil
}

func writeBadStateViews(ctx context.Context, n *node, t *strings.Builder) error {
	stdout, stderr, code, err := n.cli(ctx, "status")
	if err != nil {
		return err
	}
	// The reference ranges over a map of warnings, so their order varies.
	lines := strings.Split(stdout, "\n")
	slices.Sort(lines)
	fmt.Fprintf(t, "status: exit %d\n%s\n%s", code, strings.Join(lines, "\n"), stderr)
	stdout, _, _, err = n.cli(ctx, "status", "--json")
	if err != nil {
		return err
	}
	var st struct {
		BackendState string
		Health       []string
	}
	if err := json.Unmarshal([]byte(stdout), &st); err != nil {
		return err
	}
	slices.Sort(st.Health)
	fmt.Fprintf(t, "status --json: %s %q\n", st.BackendState, st.Health)
	if st.BackendState != "NoState" {
		return writeStateDir(n, t)
	}
	for _, args := range [][]string{{"up", "--login-server=http://127.0.0.1:9"}, {"login", "--login-server=http://127.0.0.1:9"}} {
		_, stderr, code, err := n.cli(ctx, args...)
		if err != nil {
			return err
		}
		fmt.Fprintf(t, "%s: exit %d: %s", args[0], code, stderr)
	}
	return nil
}

// writeStateDir records the state file's directory and its mode, as MkStateDir made it.
func writeStateDir(n *node, t *strings.Builder) error {
	info, err := os.Stat(filepath.Dir(n.state))
	if err != nil {
		return err
	}
	_, err = os.Stat(n.state)
	fmt.Fprintf(t, "state dir: %v, state file: %v\n", info.Mode(), err)
	return nil
}
