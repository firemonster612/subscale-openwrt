// Keep CLI error output separate from stdout and preserve its exit status.

package scenario

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCLIRetainsStderr(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf 'out\\n'\nprintf 'err\\n' >&2\nexit 7\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	n := node{dir: dir}
	stdout, stderr, code, err := n.cli(context.Background(), "status")
	if err != nil || code != 7 || stdout != "out\n" || stderr != "err\n" {
		t.Fatalf("stdout=%q stderr=%q exit=%d err=%v", stdout, stderr, code, err)
	}
}
