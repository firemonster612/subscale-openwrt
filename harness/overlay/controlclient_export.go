// Test-only access to the pinned controlclient map session through a Go overlay.
package controlclient

import (
	"context"
	"time"

	"tailscale.com/control/controlknobs"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

type oracleMapClock struct{ tstime.StdClock }

func (oracleMapClock) Now() time.Time { return time.Unix(1700000000, 123456789).UTC() }

type oracleMapUpdater struct{}

func (oracleMapUpdater) UpdateFullNetmap(*netmap.NetworkMap) {}

// OracleNetmap applies decoded responses through the production mapSession.
// The oracle harness calls this sequentially; the package clock is restored.
func OracleNetmap(responses []*tailcfg.MapResponse) (*netmap.NetworkMap, error) {
	old := clock
	clock = oracleMapClock{}
	defer func() { clock = old }()
	ms := newMapSession(key.NewNode(), oracleMapUpdater{}, new(controlknobs.Knobs))
	ms.altClock = clock
	defer ms.Close()
	for _, r := range responses {
		if r.KeepAlive {
			continue
		}
		if err := ms.HandleNonKeepAliveMapResponse(context.Background(), r); err != nil {
			return nil, err
		}
	}
	return ms.netmap(), nil
}
