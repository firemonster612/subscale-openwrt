// Drive the C DERP client (test/magic/derpcheck.c) and receive with Go's DERP client.

package check

import (
	"context"
	"fmt"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/types/key"
)

func derpGoRecv(ctx context.Context, c *derphttp.Client, wantSrc key.NodePublic, seq, size int) error {
	for {
		m, err := c.Recv()
		if err != nil {
			return err
		}
		if rp, ok := m.(derp.ReceivedPacket); ok {
			if rp.Source != wantSrc || len(rp.Data) != size {
				return fmt.Errorf("c packet source/length mismatch")
			}
			for i, b := range rp.Data {
				if b != byte(seq+i*17) {
					return fmt.Errorf("c packet %d byte %d mismatch", seq, i)
				}
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}
