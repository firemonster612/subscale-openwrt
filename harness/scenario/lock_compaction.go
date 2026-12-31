// Tailnet lock store compaction, the last rows of lock-filter: control appends a chain of
// NoOps with a checkpoint; node0, stopped, has its stored AUMs backdated a month, and its
// next sync compacts back to that checkpoint. node0 then runs the other implementation's
// daemon on the compacted directory, which must open it and keep filtering; the round
// repeats, so each implementation compacts a store the other then opens.

package scenario

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fxamacker/cbor/v2"
	"tailscale.com/tka"

	"subscale/harness/sys"
)

// lockFile is tka.FS's fsHashInfo.
type lockFile struct {
	AUM     cbor.RawMessage `cbor:"2,keyasint"`
	Created int64           `cbor:"3,keyasint,omitempty"`
	Purged  int64           `cbor:"4,keyasint,omitempty"`
}

// lockFiles reads every AUM file of n's tailnet lock state, by path.
func lockFiles(n *node) (map[string]lockFile, error) {
	paths, _ := filepath.Glob(filepath.Join(n.dir, "tka-profiles", "*", "*", "*"))
	files := map[string]lockFile{}
	for _, path := range paths {
		var h tka.AUMHash
		if h.UnmarshalText([]byte(filepath.Base(path))) != nil {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var f lockFile
		if err := cbor.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		files[path] = f
	}
	return files, nil
}

// ageLock backdates the commit time of n's live AUMs by a month, past CompactionDefaults'
// two weeks.
func ageLock(n *node) error {
	files, err := lockFiles(n)
	if err != nil {
		return err
	}
	enc, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		return err
	}
	for path, f := range files {
		if f.Purged != 0 {
			continue
		}
		f.Created = time.Now().Add(-30 * 24 * time.Hour).Unix()
		b, err := enc.Marshal(f)
		if err == nil {
			err = os.WriteFile(path, b, 0o644)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// lockStore stops n once its last active ancestor is cp (compaction records it before
// purging, and both daemons finish compacting before they exit), then is n's store: live and
// purged AUMs, and whether every purged file still holds its AUM, as tka.FS leaves it. A
// build without Tailnet Lock stores nothing.
func lockStore(r scenarioRun, n *node, cp tka.AUMHash) (map[string]any, error) {
	status, err := n.readLockStatus(r.ctx)
	if err != nil {
		return nil, err
	}
	if status.omitted() {
		n.stop()
		return map[string]any{"store": "none"}, nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	err = sys.WaitFor(ctx, func() (bool, error) {
		ancestors, _ := filepath.Glob(filepath.Join(n.dir, "tka-profiles", "*", "last_active_ancestor"))
		for _, path := range ancestors {
			if b, _ := os.ReadFile(path); string(b) == string(cp[:]) {
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, fail("node%d did not compact to the chain's checkpoint: %v", n.index, err)
	}
	n.stop()
	files, err := lockFiles(n)
	if err != nil {
		return nil, err
	}
	live, purged, kept := 0, 0, true
	for _, f := range files {
		if f.Purged == 0 {
			live++
		} else {
			purged++
			kept = kept && len(f.AUM) > 0
		}
	}
	return map[string]any{"live": live, "purged": purged, "purgedKeepAUM": kept}, nil
}

// lockCompactRound compacts node0's store with its current daemon, then swaps daemons.
func lockCompactRound(r scenarioRun, round int) error {
	n := r.nodes[0]
	stage := fmt.Sprintf("compacted%d", round)
	cp, head, err := r.t.control.AddLockChain(30, 3)
	if err != nil {
		return err
	}
	lockDirs(r, stage+"-chained", head) // node0 stores the chain before it stops
	n.stop()
	if err := ageLock(n); err != nil {
		return err
	}
	head, err = r.t.control.AddLockKey() // the sync that follows compacts
	if err != nil {
		return err
	}
	if err := n.start(r.ctx, n.impl); err != nil {
		return err
	}
	store, err := lockStore(r, n, cp)
	if err != nil {
		return err
	}
	r.record(stage+".node0.store", store)
	if err := n.start(r.ctx, n.impl.otherDaemon()); err != nil {
		return err
	}
	lockDirs(r, stage+"-swapped", head)
	return awaitLock(r.ctx, r, stage+"-swapped", []int{2, 2, 2})
}
