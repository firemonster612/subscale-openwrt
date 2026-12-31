// Check that v1.104.7 state loads beyond the former eight-account cap.

package scenario

import (
	"os"
	"path/filepath"

	"subscale/harness/sys"
)

func profileCapacity(r scenarioRun, n *node) error {
	saved, err := os.ReadFile(sys.RepoFile("test/testdata/ref-nine-profiles.json"))
	if err != nil {
		return err
	}
	n.stop()
	if err := os.WriteFile(filepath.Join(n.dir, "state"), saved, 0600); err != nil {
		return err
	}
	if err := n.start(r.ctx, n.impl); err != nil {
		return err
	}
	all, err := profileList(r.ctx, n)
	if err != nil || len(all) != 9 {
		return fail("reference state: got %d profiles, want 9: %v", len(all), err)
	}
	if err := profileCLI(r, n, 0, "switch", "--list", "--json"); err != nil {
		return err
	}
	if err := recordAPI(r, n, "DELETE", "profiles/0008", ""); err != nil {
		return err
	}
	// tailscale login must be able to begin even with eight saved accounts.
	if err := recordAPI(r, n, "PUT", "profiles/", ""); err != nil {
		return err
	}
	return recordAPI(r, n, "POST", "reset-auth", "")
}
