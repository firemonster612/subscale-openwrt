// Run embedded DNS scripts with their shared wire-format helper.

package scenario

import (
	"context"
	_ "embed"
	"os"
	"path/filepath"

	"subscale/harness/sys"
)

//go:embed scripts/dns_query.py
var dnsQueryModule string

func runDNSProbe(ctx context.Context, n *node, args ...string) ([]byte, error) {
	if err := os.WriteFile(filepath.Join(n.dir, "dns_query.py"), []byte(dnsQueryModule), 0o600); err != nil {
		return nil, err
	}
	cmd := sys.InNetns(ctx, n.netns(), append([]string{"python3", "-B"}, args...)...)
	cmd.Env = append(cmd.Environ(), "PYTHONPATH="+n.dir)
	return cmd.CombinedOutput()
}
