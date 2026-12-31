// Ensure a quiet but incomplete route-change update cannot start the churn check.
package scenario

import (
	"context"
	"errors"
	"testing"
	"time"

	"tailscale.com/types/key"
)

func TestNetmonSettleWaitsForRouteEndpoints(t *testing.T) {
	node0, node1 := key.NewNode().Public(), key.NewNode().Public()
	c := &netmonCapture{
		endpoints: map[key.NodePublic][]string{
			node0: {"10.99.0.10:1234", "10.99.0.10:1234", "10.99.0.20:1234"},
			node1: {"10.99.0.11:5678"},
		},
		changed: time.Now().Add(-3 * time.Second),
	}
	// WaitFor checks once before observing cancellation, so this needs no sleep.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.settle(ctx, "10.99.0.10:", "10.99.0.20:"); !errors.Is(err, context.Canceled) {
		t.Fatalf("transient cached/local duplicate settled: %v", err)
	}
	c.endpoints[node0] = []string{"10.99.0.10:1234", "10.99.0.20:1234"}
	if err := c.settle(ctx, "10.99.0.10:", "10.99.0.20:"); err != nil {
		t.Fatalf("complete route endpoints did not settle: %v", err)
	}
}
