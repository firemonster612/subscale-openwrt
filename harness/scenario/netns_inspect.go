// Run a command inside a node's network namespace.

package scenario

import (
	"context"
	"fmt"

	"subscale/harness/sys"
)

func inspectNetns(ctx context.Context, n *node, args ...string) (string, error) {
	out, err := sys.InNetns(ctx, n.netns(), args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("node%d %v: %w: %s", n.index, args, err, out)
	}
	return string(out), nil
}
