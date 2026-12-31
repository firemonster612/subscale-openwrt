package scenario

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(
		scenarioDef{name: "health-warnings", nodes: 1, run: bodyRun(healthWarnings)},
		scenarioDef{name: "health-legacy", nodes: 1, run: bodyRun(healthLegacy)},
		scenarioDef{name: "health-dns", nodes: 1, acceptDNS: true, setup: healthDNSSetup,
			prepareNode: prepareHealthDNS, run: bodyRun(healthDNS)},
	)
}

type healthProbe struct {
	r scenarioRun
	n *node
	k key.NodePublic
}

func (p healthProbe) mapUpdate(m *tailcfg.MapResponse) func() error {
	return func() error {
		if !p.r.t.control.AddRawMapResponse(p.k, m) {
			return fmt.Errorf("control rejected health map")
		}
		return nil
	}
}

// BrokenSince is the only variable field. Verify the actual ETag before
// replacing it with the same hash calculated without the wall time.
func healthWithoutTime(state *health.State) (*health.State, error) {
	result := &health.State{}
	for code, warning := range state.Warnings {
		if result.Warnings == nil {
			result.Warnings = make(map[health.WarnableCode]health.UnhealthyState)
		}
		etag := warning.ETag
		warning.ETag = ""
		data, err := json.Marshal(warning)
		if err != nil {
			return nil, err
		}
		if want := fmt.Sprintf("%x", sha256.Sum256(append(data, '\n'))); want != etag {
			return nil, fail("%s ETag = %q, want %q", code, etag, want)
		}
		if warning.BrokenSince == nil {
			warning.ETag = etag
		} else {
			warning.BrokenSince = nil
			data, err = json.Marshal(warning)
			if err != nil {
				return nil, err
			}
			warning.ETag = fmt.Sprintf("%x", sha256.Sum256(append(data, '\n')))
		}
		result.Warnings[code] = warning
	}
	return result, nil
}

func (p healthProbe) expect(phase string, trigger func() error, codes ...health.WarnableCode) error {
	return p.expectWithin(phase, 3*time.Second, trigger, codes...)
}

func (p healthProbe) expectWithin(phase string, wait time.Duration, trigger func() error, codes ...health.WarnableCode) error {
	var got *health.State
	var normalizeErr error
	ctx, cancel := context.WithTimeout(p.r.ctx, wait)
	defer cancel()
	r := p.r
	r.ctx = ctx
	if err := recordLiveNotifyContext(r, p.n, ipn.NotifyHealthActions, phase+".bus", trigger, func(n ipn.Notify) any {
		if n.Health == nil || len(n.Health.Warnings) != len(codes) {
			return nil
		}
		for _, code := range codes {
			if _, ok := n.Health.Warnings[code]; !ok {
				return nil
			}
		}
		got, normalizeErr = healthWithoutTime(n.Health)
		return got
	}); err != nil {
		return err
	}
	if normalizeErr != nil {
		return normalizeErr
	}
	if got == nil {
		status, _ := p.n.status(p.r.ctx)
		return fail("%s: no IPN health update with %v, status health %q", phase, codes, status.Health)
	}
	raw, err := c2nSend(p.r.ctx, p.r.t, p.k, c2nCase{method: "GET", target: "/debug/health"})
	if err != nil {
		return err
	}
	var state health.State
	if err := json.Unmarshal([]byte(raw["body"].(string)), &state); err != nil {
		return err
	}
	snapshot, err := healthWithoutTime(&state)
	if err != nil {
		return err
	}
	raw["body"] = snapshot
	p.r.record(phase+".c2n", raw)
	return p.status(phase)
}

func (p healthProbe) status(phase string) error {
	output, _, code, err := p.n.cli(p.r.ctx, "status", "--json")
	if err != nil || code != 0 {
		return fail("%s: status --json exit %d: %v", phase, code, err)
	}
	var status struct{ Health []string }
	if err := json.Unmarshal([]byte(output), &status); err != nil {
		return err
	}
	output, _, code, err = p.n.cli(p.r.ctx, "status")
	if err != nil || code != 0 {
		return fail("%s: status exit %d: %v", phase, code, err)
	}
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		if warning, found := strings.CutPrefix(line, "#     - "); found {
			lines = append(lines, warning)
		}
	}
	// Native warnings may come in any order. Control warnings must come sorted.
	if !strings.HasPrefix(phase, "display") {
		slices.Sort(status.Health)
		slices.Sort(lines)
	}
	if !slices.Equal(status.Health, lines) {
		return fail("%s: status printed %q, status --json Health was %q", phase, lines, status.Health)
	}
	p.r.record(phase+".status", lines)
	p.r.record(phase+".status-json", status.Health)
	return nil
}

func healthLegacy(r scenarioRun) error {
	n := r.nodes[0]
	k, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	p := healthProbe{r, n, k}
	legacy := strings.Repeat("long legacy warning. ", 220) + "End of legacy warning."
	wantLegacy := "Coordination server reports an issue: The coordination server is reporting a health issue: " + legacy
	for _, step := range []struct {
		phase       string
		mapResponse tailcfg.MapResponse
		want        string
	}{
		{"legacy", tailcfg.MapResponse{Health: []string{legacy}}, wantLegacy},
		{"display-replaces-legacy", tailcfg.MapResponse{DisplayMessages: map[tailcfg.DisplayMessageID]*tailcfg.DisplayMessage{
			"notice": {Text: "Display warning."},
		}}, "Display warning."},
		{"legacy-after-reset", tailcfg.MapResponse{DisplayMessages: map[tailcfg.DisplayMessageID]*tailcfg.DisplayMessage{
			"*": nil,
		}}, wantLegacy},
	} {
		if err := p.mapUpdate(&step.mapResponse)(); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
		err := sys.WaitFor(ctx, func() (bool, error) {
			status, err := n.status(ctx)
			return slices.Equal(status.Health, []string{step.want}), err
		})
		cancel()
		if err != nil {
			return fmt.Errorf("%s: waiting for the expected status warning: %w", step.phase, err)
		}
		if err := p.status(step.phase); err != nil {
			return err
		}
	}
	return nil
}

func healthWarnings(r scenarioRun) error {
	n := r.nodes[0]
	k, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	p := healthProbe{r, n, k}
	for _, value := range []string{"net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"} {
		if err := sys.Sysctl(r.ctx, n.netns(), value); err != nil {
			return err
		}
	}
	snat := func(disabled bool, routes string) func() error {
		return func() error {
			_, err := n.patchPrefs(r.ctx, fmt.Sprintf(
				`{"NoSNATSet":true,"NoSNAT":%t,"AdvertiseRoutesSet":true,"AdvertiseRoutes":%s}`,
				disabled, routes))
			return err
		}
	}
	if err := p.expect("snat-disabled", snat(true, `["0.0.0.0/0","::/0"]`),
		"nosnat-with-advertised-exit-node"); err != nil {
		return err
	}
	if err := p.expect("snat-recovered", snat(false, "[]")); err != nil {
		return err
	}
	if err := p.expect("display-added", p.mapUpdate(&tailcfg.MapResponse{
		DisplayMessages: map[tailcfg.DisplayMessageID]*tailcfg.DisplayMessage{
			"a": {Title: "Warning", Text: "Details", Severity: tailcfg.SeverityHigh,
				ImpactsConnectivity: true, PrimaryAction: &tailcfg.DisplayMessageAction{
					Label: "Ignore", URL: "javascript:alert(1)"}},
			"z": {Title: "Notice", PrimaryAction: &tailcfg.DisplayMessageAction{
				Label: "Help", URL: "https://example.org/help"}},
		},
	}), "control-health.a", "control-health.z"); err != nil {
		return err
	}
	if err := p.expect("display-deleted", p.mapUpdate(&tailcfg.MapResponse{
		DisplayMessages: map[tailcfg.DisplayMessageID]*tailcfg.DisplayMessage{"a": nil},
	}), "control-health.z"); err != nil {
		return err
	}
	if err := p.expect("display-reset", p.mapUpdate(&tailcfg.MapResponse{
		DisplayMessages: map[tailcfg.DisplayMessageID]*tailcfg.DisplayMessage{"*": nil},
	})); err != nil {
		return err
	}
	return p.derpFault()
}

func (p healthProbe) derpFault() error {
	original := p.r.t.control.DERPMap
	region := *original.Regions[1]
	node := *region.Nodes[0]
	node.DERPPort = 1 // no relay listening, but STUN continues selecting region 1
	region.RegionName, region.Nodes = "Lab", []*tailcfg.DERPNode{&node}
	failed := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: &region}}
	if err := p.expectWithin("relay-unreachable", 25*time.Second,
		p.mapUpdate(&tailcfg.MapResponse{DERPMap: failed}), "no-derp-connection"); err != nil {
		return err
	}
	return p.expectWithin("relay-recovered", 10*time.Second,
		p.mapUpdate(&tailcfg.MapResponse{DERPMap: original}))
}

func healthDNSSetup(r *scenarioRun) error {
	r.t.control.DNSConfig = &tailcfg.DNSConfig{
		Proxied: true, Domains: []string{"example.ts.net"},
		Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.53"}},
	}
	return nil
}

func prepareHealthDNS(_ *scenarioRun, n *node) error {
	return prepareDNSOS(n, dnsOSMode{files: map[string]string{
		"dns-bin/getenforce": "#!/bin/sh\necho Enforcing\n",
		"dns-bin/restorecon": "#!/bin/sh\ntest ! -e \"${0%/dns-bin/restorecon}/relabel-fails\"\n",
	}})
}

func healthDNS(r scenarioRun) error {
	n := r.nodes[0]
	k, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	p := healthProbe{r, n, k}
	backup := filepath.Join(n.dir, "dns-etc/resolv.pre-tailscale-backup.conf")
	if err := sys.WaitFor(r.ctx, func() (bool, error) {
		_, err := os.Stat(backup)
		return err == nil, nil
	}); err != nil {
		return err
	}
	split := func(server string) func() error {
		return p.mapUpdate(&tailcfg.MapResponse{
			DNSConfig: &tailcfg.DNSConfig{Proxied: true, Domains: []string{"example.ts.net"},
				Routes: map[string][]*dnstype.Resolver{"corp.example": {{Addr: server}}}},
		})
	}
	if err := p.expect("dns-read-failed", func() error {
		if err := os.Remove(backup); err != nil {
			return err
		}
		return split("192.0.2.54")()
	}, "dns", "dns-read-os-config-failed"); err != nil {
		return err
	}
	if err := p.expect("dns-read-recovered", func() error {
		if err := os.WriteFile(backup, []byte(dnsInitial), 0o644); err != nil {
			return err
		}
		return split("192.0.2.55")()
	}); err != nil {
		return err
	}
	return p.relabelFault()
}

func (p healthProbe) relabelFault() error {
	failure := filepath.Join(p.n.dir, "relabel-fails")
	dns := func(domain string) func() error {
		return p.mapUpdate(&tailcfg.MapResponse{
			DNSConfig: &tailcfg.DNSConfig{Proxied: true, Domains: []string{domain},
				Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.53"}}},
		})
	}
	if err := p.expect("relabel-failed", func() error {
		if err := os.WriteFile(failure, nil, 0o644); err != nil {
			return err
		}
		return dns("broken.example")()
	}, "resolv-conf-relabel-failed"); err != nil {
		return err
	}
	return p.expect("relabel-recovered", func() error {
		if err := os.Remove(failure); err != nil {
			return err
		}
		return dns("healthy.example")()
	})
}
