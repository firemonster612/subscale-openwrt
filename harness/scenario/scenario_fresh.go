// A node that never logged in: status, ip and an up whose login server refuses connections.

package scenario

import (
	"os"
	"path/filepath"
	"time"
)

func init() {
	register(scenarioDef{name: "fresh", nodes: 1, run: idleRun(fresh)},
		scenarioDef{name: "fresh-mem", nodes: 1, memoryState: true, run: idleRun(freshInMemory)})
}

func fresh(r scenarioRun) error {
	for _, args := range [][]string{{"status", "--json"}, {"status"}, {"ip", "-4"},
		r.nodes[0].upArgs("http://"+bridgeIP+":1", 3*time.Second), {"status", "--json"}} {
		if _, _, err := r.observe(r.nodes[0], args...); err != nil {
			return err
		}
	}
	return nil
}

// freshInMemory runs fresh with "mem:" state, which must write no file.
func freshInMemory(r scenarioRun) error {
	if err := fresh(r); err != nil {
		return err
	}
	n := r.nodes[0]
	files, err := os.ReadDir(n.cmd.Dir)
	if err != nil || len(files) != 0 {
		return fail("memory state wrote files in scratch directory: %v: %v", files, err)
	}
	if _, err := os.Stat(filepath.Join(n.dir, "state")); !os.IsNotExist(err) {
		return fail("memory state created a state file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(n.dir, "tailscaled.state")); !os.IsNotExist(err) {
		return fail("statedir overrode memory state: %v", err)
	}
	return nil
}
