// Compare the response from PeerAPI's doctor with and without a debug-peer grant.

package scenario

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
)

func init() {
	register(scenarioDef{name: "peerapi-doctor", nodes: 2, setup: peerAPIDoctorSetup,
		run: bodyRun(withAddresses(peerAPIDoctor))})
}

func peerAPIDoctorSetup(r *scenarioRun) error {
	r.t.control.AllNodesSameUser = false
	r.t.control.DefaultNodeCapabilities = &tailcfg.NodeCapMap{nodecap.Debug: nil}
	r.t.control.DNSConfig = &tailcfg.DNSConfig{Resolvers: []*dnstype.Resolver{{Addr: "100.100.100.100"}}}
	r.nodeEnv = append(r.nodeEnv, "SUBSCALE_DIAGNOSTICS_TEST=visible")
	return nil
}

//go:embed scripts/peer_api_doctor.py
var peerAPIDoctorProbe string

func peerAPIDoctor(r scenarioRun) error {
	target := r.nodes[1]
	ports, targetKey, err := peerAPIPorts(r.ctx, r.t, target)
	if err != nil {
		return err
	}
	probe := func(method, host string, port uint16) error {
		out, err := sys.InNetns(r.ctx, r.nodes[0].netns(), "python3", "-c", peerAPIDoctorProbe,
			host, fmt.Sprint(port), method).CombinedOutput()
		if err != nil {
			return fail("PeerAPI doctor %s: %v: %s", method, err, out)
		}
		var reply struct {
			Status  int
			Headers map[string]string
			Body    string
		}
		if err := json.Unmarshal(out, &reply); err != nil {
			return fmt.Errorf("decode doctor probe: %w", err)
		}
		lines := strings.Split(reply.Body, "\n")
		if reply.Status == 200 && method != "HEAD" {
			checks := lines[2 : len(lines)-2]
			for i, line := range checks {
				checks[i] = normalizeDoctorLine(line)
			}
			sort.Strings(checks)
		}
		reply.Body = strings.Join(lines, "\n")
		if strings.Contains(host, ":") {
			method += ".ipv6"
		}
		r.record(method, reply)
		return nil
	}
	if err := probe("denied", r.addresses[1], ports["peerapi4"]); err != nil {
		return err
	}
	if err := peerAPIDiagnostics(r, ports["peerapi4"], "denied"); err != nil {
		return err
	}
	if err := grantPeerAPI(r, targetKey, peercap.DebugPeer); err != nil {
		return err
	}
	if err := peerAPIDiagnostics(r, ports["peerapi4"], "debug-granted"); err != nil {
		return err
	}
	targetIPv6 := r.t.control.Node(targetKey).Addresses[1].Addr()
	if err := probe("denied", targetIPv6.String(), ports["peerapi6"]); err != nil {
		return err
	}
	// Force the output past net/http's 2 KiB buffer so the probe checks streaming.
	var routes strings.Builder
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&routes, "route add blackhole 198.51.100.%d/32\n", i)
	}
	ip := sys.InNetns(r.ctx, target.netns(), "ip", "-batch", "-")
	ip.Stdin = strings.NewReader(routes.String())
	if out, err := ip.CombinedOutput(); err != nil {
		return fmt.Errorf("add doctor routes: %v: %s", err, out)
	}
	if err := awaitDoctorLinkLocal(r.ctx, target); err != nil {
		return err
	}
	for _, method := range []string{"GET", "POST", "HEAD"} {
		if err := probe(method, r.addresses[1], ports["peerapi4"]); err != nil {
			return err
		}
	}
	if err := grantPeerAPI(r, targetKey, peercap.WakeOnLAN); err != nil {
		return err
	}
	if err := refreshWoLInterfaces(r.ctx, target); err != nil {
		return fmt.Errorf("refresh interfaces for WoL: %w", err)
	}
	return peerAPIDiagnostics(r, ports["peerapi4"], "wol-granted")
}

func awaitDoctorLinkLocal(parent context.Context, n *node) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		out, err := sys.InNetns(ctx, n.netns(), "ip", "-6", "route", "show", "table", "local", "dev", "eth0").Output()
		return strings.Contains(string(out), "local fe80:"), err
	})
	if err != nil {
		return fmt.Errorf("wait for the eth0 link-local route: %w", err)
	}
	return nil
}

func grantPeerAPI(r scenarioRun, targetKey key.NodePublic, cap peercap.Cap) error {
	rules := append([]tailcfg.FilterRule{}, tailcfg.FilterAllowAll...)
	rules = append(rules, tailcfg.FilterRule{SrcIPs: []string{r.addresses[0]}, CapGrant: []tailcfg.CapGrant{{
		Dsts:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		CapMap: tailcfg.PeerCapMap{cap: nil},
	}}})
	if !r.t.control.AddRawMapResponse(targetKey, &tailcfg.MapResponse{PacketFilter: rules}) {
		return fmt.Errorf("grant %s", cap)
	}
	wait, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		code, body, err := r.nodes[1].localAPIRequest(wait, "GET", "/localapi/v0/whois?addr="+r.addresses[0], "")
		return code == 200 && strings.Contains(body, string(cap)), err
	}); err != nil {
		return fail("waiting for %s grant: %v", cap, err)
	}
	return nil
}
