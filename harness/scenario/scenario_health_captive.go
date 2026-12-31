package scenario

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"subscale/harness/sys"
	"tailscale.com/tailcfg"
)

const captiveSlowIP = "10.99.0.2"
const captivePortalMetric = "captiveportal_detected"

func init() {
	register(scenarioDef{name: "health-captive", nodes: 1, setup: setupHealthCaptive, run: bodyRun(healthCaptive)})
}

func setupHealthCaptive(r *scenarioRun) error {
	dm := r.t.control.DERPMap
	preferred := dm.Regions[1]
	delete(dm.Regions, 1)
	preferred.RegionID = 2
	preferred.Nodes[0].RegionID = 2
	preferred.Nodes[0].CanPort80 = true
	dm.Regions[2] = preferred

	// Five lower-numbered candidates would fill the probe limit without preference.
	slow := &tailcfg.DERPRegion{RegionID: 1, RegionCode: "slow"}
	for i := 0; i < 5; i++ {
		slow.Nodes = append(slow.Nodes, &tailcfg.DERPNode{
			Name: fmt.Sprintf("slow%d", i), RegionID: 1, HostName: captiveSlowIP, IPv4: captiveSlowIP, IPv6: "none",
			STUNOnly: true, STUNPort: -1, CanPort80: true,
		})
	}
	dm.Regions[1] = slow
	return sys.IP(r.ctx, "addr", "add", captiveSlowIP+"/24", "dev", "tsbr0")
}

func healthCaptive(r scenarioRun) error {
	var intercepted atomic.Bool
	intercepted.Store(true)
	started := make(chan struct{})
	canceled := make(chan time.Duration, 1)
	var once sync.Once
	listener, err := net.Listen("tcp4", ":80")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !intercepted.Load() {
			w.Header().Set("X-Tailscale-Response", "response "+req.Header.Get("X-Tailscale-Challenge"))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if req.Host == captiveSlowIP {
			at := time.Now()
			once.Do(func() { close(started) })
			<-req.Context().Done()
			select {
			case canceled <- time.Since(at):
			default:
			}
			return
		}
		if req.Host != bridgeIP {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-started:
			w.Header().Set("Location", "/login")
			w.Header().Set("Set-Cookie", "session="+strings.Repeat("x", 4096))
			w.WriteHeader(http.StatusFound)
		case <-req.Context().Done():
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	n := r.nodes[0]
	before, err := scrapeCounters(r.ctx, n, captivePortalMetric)
	if err != nil {
		return err
	}
	k, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	p := healthProbe{r, n, k}
	update := &tailcfg.MapResponse{DisplayMessages: map[tailcfg.DisplayMessageID]*tailcfg.DisplayMessage{
		"connectivity-test": {Text: "Connectivity problem for test.", ImpactsConnectivity: true},
	}}
	if err := p.expectWithin("portal-detected", 10*time.Second, p.mapUpdate(update),
		"control-health.connectivity-test", "captive-portal-detected"); err != nil {
		return err
	}
	select {
	case elapsed := <-canceled:
		if elapsed >= 2*time.Second {
			return fail("slow portal request was canceled after %s", elapsed)
		}
	case <-time.After(time.Second):
		return fail("portal detection did not cancel the slow request")
	}
	if err := p.expectWithin("portal-recovered", 10*time.Second, func() error {
		intercepted.Store(false)
		return nil
	}, "control-health.connectivity-test"); err != nil {
		return err
	}
	after, err := scrapeCounters(r.ctx, n, captivePortalMetric)
	if err != nil {
		return err
	}
	if delta := after[0] - before[0]; delta != 1 {
		return fmt.Errorf("%s incremented by %d across detection and recovery, want 1", captivePortalMetric, delta)
	}
	return recordClientMetrics(r, n, "portal-counter", func(name string) bool { return name == captivePortalMetric })
}
