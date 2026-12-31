// Check the debug root's inbox flags using a file larger than the CLI response buffer.

package scenario

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func debugFile(r scenarioRun, n *node) error {
	dirs, err := filepath.Glob(filepath.Join(n.dir, "files", "*"))
	if err != nil || len(dirs) != 1 {
		return fmt.Errorf("debug inbox: %v %v", dirs, err)
	}
	content := strings.Repeat("debug file stream\n", 20000)
	if err := os.WriteFile(filepath.Join(dirs[0], "debug-file.txt"), []byte(content), 0600); err != nil {
		return err
	}
	out, stderr, code, err := n.cli(r.ctx, "debug", "--file=debug-file.txt")
	if err != nil {
		return err
	}
	if out != content || code != 0 {
		return fmt.Errorf("debug file: %d, %d bytes: %s", code, len(out), stderr)
	}
	if at := strings.Index(stderr, "Size: "); at >= 0 {
		stderr = stderr[at:]
	}
	r.record("debug.file-content", map[string]any{"bytes": len(out), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(out))), "stderr": stderr, "exit": code})
	for _, flag := range []string{"--file=get", "--file=delete:debug-file.txt", "--file=get"} {
		out, stderr, code, err := n.cli(r.ctx, "debug", flag)
		if err != nil {
			return err
		}
		r.record("debug.file", map[string]any{"flag": flag, "stdout": out, "stderr": stderr, "exit": code})
	}
	return nil
}
