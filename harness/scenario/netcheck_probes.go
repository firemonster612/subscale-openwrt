// Netcheck probes for metrics-netcheck: bound sockets, hostname-only STUN, fallbacks,
// incremental maps and verbose logs.

package scenario

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"subscale/harness/sys"
	"time"

	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
)

func incrementalMap(r scenarioRun, n *node) error {
	dm := r.t.control.DERPMap.Clone()
	const avoid = 2
	region := *dm.Regions[1]
	relay := *region.Nodes[0]
	relay.Name, relay.RegionID = "avoid-stun", avoid
	//lint:ignore SA1019 The pinned reference probes Avoid regions in full reports and skips them in incremental reports.
	region.RegionID, region.RegionCode, region.Avoid = avoid, "avoid", true
	region.Nodes = []*tailcfg.DERPNode{&relay}
	dm.Regions[avoid] = &region
	dm.HomeParams = &tailcfg.DERPHomeParams{RegionScore: map[tailcfg.DERPRegionID]float64{1: 0.001}}
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	if !r.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{DERPMap: dm}) {
		return fmt.Errorf("inject incremental DERP map")
	}
	return sys.WaitFor(r.ctx, func() (bool, error) {
		status, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/derpmap", "")
		return status == 200 && strings.Contains(body, relay.Name), err
	})
}

func netcheckFlags(r scenarioRun, n *node) error {
	logTime := regexp.MustCompile(`(?m)^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d `)
	for _, flags := range [][]string{
		{"--bind-port=-1", "--format=json"},
		{"--bind-address=", "--format=json-line"},
		{"--bind-address=example.invalid"},
		{"--format=json-lines"},
		{"--bind-address=192.0.2.77", "--bind-port=43211", "--format=json-lines"},
	} {
		args := append([]string{"netcheck"}, flags...)
		out, stderr, exit, err := n.cli(r.ctx, args...)
		if err != nil || exit != 1 || out != "" {
			return fmt.Errorf("%v: exit %d, stderr %q, stdout %q, %v", args, exit, stderr, out, err)
		}
		r.record("netcheck-invalid", map[string]any{"flags": flags, "stderr": logTime.ReplaceAllString(stderr, "")})
	}
	for _, explicit := range []bool{false, true} {
		const port = 43121
		args := []string{"netcheck", "--format=json-line"}
		if explicit {
			args = append(args, "--bind-address=10.99.0.10", fmt.Sprintf("--bind-port=%d", port))
		}
		cmd := n.cliCommand(r.ctx, 0, args...)
		envBind := fmt.Sprintf("10.99.0.10:%d", port)
		if explicit {
			envBind = "ignored-by-flags"
		}
		cmd.Env = append(os.Environ(), "TZ=Europe/Berlin", "TS_DEBUG_NETCHECK_UDP_BIND="+envBind)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("bound netcheck: stderr %q, stdout %q, %v", stderr.String(), out, err)
		}
		report, err := netcheckBoundReport(out, port)
		if err != nil {
			return err
		}
		r.record("netcheck-bound", map[string]any{"explicit": explicit, "report": report, "stderr": logTime.ReplaceAllString(stderr.String(), "")})
	}
	return nil
}

func netcheckBoundReport(out []byte, port uint16) (map[string]any, error) {
	var report map[string]any
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, err
	}
	endpoint, _ := report["GlobalV4"].(string)
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil || addr.Port() != port {
		return nil, fmt.Errorf("netcheck did not use the bound port: %q, %v", endpoint, err)
	}
	now, _ := report["Now"].(string)
	if _, err := time.Parse(time.RFC3339Nano, now); err != nil || !strings.HasSuffix(now, "Z") {
		return nil, fmt.Errorf("netcheck JSON time is not UTC: %q, %v", now, err)
	}
	for _, key := range []string{"Now", "RegionLatency", "RegionV4Latency", "RegionV6Latency"} {
		delete(report, key)
	}
	return report, nil
}

func netcheckHostname(r scenarioRun, n *node) error {
	const host = "stun.subscale.test"
	dm := r.t.control.DERPMap.Clone()
	for _, region := range dm.Regions {
		for _, relay := range region.Nodes {
			relay.HostName = host
			relay.IPv4, relay.IPv6, relay.STUNTestIP = "", "none", ""
		}
	}
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	if !r.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{DERPMap: dm}) {
		return fmt.Errorf("inject DNS-only DERP map")
	}
	wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		status, body, err := n.localAPIRequest(wait, "GET", "/localapi/v0/derpmap", "")
		return status == 200 && strings.Contains(body, host), err
	}); err != nil {
		return err
	}
	out, stderr, err := netcheckWithHosts(r, n, bridgeIP+" "+host+"\n", "--format=json-line")
	if err != nil {
		return fmt.Errorf("DNS-only netcheck: %s: %w", stderr, err)
	}
	var report struct {
		UDP      bool
		GlobalV4 string
	}
	if err := json.Unmarshal(out, &report); err != nil || !report.UDP || report.GlobalV4 == "" {
		return fmt.Errorf("DNS-only STUN returned no IPv4 endpoint: %s (%v)", out, err)
	}
	r.record("netcheck-hostname", report)
	return nil
}

func netcheckWithHosts(r scenarioRun, n *node, contents string, flags ...string) ([]byte, string, error) {
	hosts := filepath.Join(n.dir, "netcheck-hosts")
	if err := os.WriteFile(hosts, []byte(contents), 0644); err != nil {
		return nil, "", err
	}
	argv := []string{"unshare", "--mount", "sh", "-ec", `mount --bind "$1" /etc/hosts; shift; exec "$@"`, "sh", hosts}
	args := n.cliArgv(append([]string{"netcheck"}, flags...)...)
	cmd := sys.InNetns(r.ctx, n.netns(), append(argv, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return out, stderr.String(), err
}

func netcheckPortal(r scenarioRun) error {
	listener, err := net.Listen("tcp4", bridgeIP+":80")
	if err != nil {
		return err
	}
	portal := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == bridgeIP {
			w.Header().Set("Content-Length", "1")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	})}
	go func() { _ = portal.Serve(listener) }()
	r.t.cleanup = append(r.t.cleanup, func() { _ = portal.Close() })
	return nil
}

func netcheckPortalWithSlowSTUN(r scenarioRun, n *node) error {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(bridgeIP)})
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() {
		var packet [512]byte
		for {
			n, peer, err := listener.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				return
			}
			if id, err := stun.ParseBindingRequest(packet[:n]); err == nil {
				time.AfterFunc(400*time.Millisecond, func() {
					_, _ = listener.WriteToUDPAddrPort(stun.Response(id, peer), peer)
				})
			}
		}
	}()
	dm := r.t.control.DERPMap.Clone()
	relay := dm.Regions[1].Nodes[0]
	relay.Name, relay.CanPort80 = "slow-stun", true
	relay.IPv4, relay.IPv6, relay.STUNTestIP = bridgeIP, "none", ""
	relay.STUNPort = listener.LocalAddr().(*net.UDPAddr).Port
	nodeKey, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	if !r.t.control.AddRawMapResponse(nodeKey, &tailcfg.MapResponse{DERPMap: dm}) {
		return fmt.Errorf("inject delayed STUN map")
	}
	wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		status, body, err := n.localAPIRequest(wait, "GET", "/localapi/v0/derpmap", "")
		return status == 200 && strings.Contains(body, relay.Name), err
	}); err != nil {
		return err
	}
	out, stderr, err := netcheckWithHosts(r, n, netcheckPortalHosts, "--format=json-line")
	if err != nil {
		return fmt.Errorf("slow STUN netcheck: %s: %w", stderr, err)
	}
	var report struct {
		UDP, CaptivePortal bool
	}
	if err := json.Unmarshal(out, &report); err != nil || !report.UDP || !report.CaptivePortal {
		return fmt.Errorf("slow STUN and captive portal must both finish: %s, %v", out, err)
	}
	r.record("netcheck-captive-with-slow-stun", report)
	return nil
}

const netcheckPortalHosts = bridgeIP + " controlplane.tailscale.com login.tailscale.com\n"

// The HTTP status failure must be logged even when the other region supplies latency.
func netcheckFailedHTTPS(r scenarioRun) (*tailcfg.DERPRegion, error) {
	s, err := sys.ListenServer(bridgeIP, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	if err != nil {
		return nil, err
	}
	s.StartTLS()
	r.t.cleanup = append(r.t.cleanup, s.Close)
	const id = 2
	node := *r.t.control.DERPMap.Regions[1].Nodes[0]
	node.Name, node.RegionID, node.STUNPort = "https-error", id, -1
	node.DERPPort = s.Listener.Addr().(*net.TCPAddr).Port
	node.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(s.Certificate().Raw))
	refused := node
	refused.Name, refused.IPv4, refused.IPv6 = "tcp-refused", "127.0.0.1", "none"
	return &tailcfg.DERPRegion{RegionID: id, RegionCode: "https-error", Nodes: []*tailcfg.DERPNode{&refused, &node}}, nil
}

func netcheckFallback(r scenarioRun, n *node) error {
	failedHTTPS, err := netcheckFailedHTTPS(r)
	if err != nil {
		return err
	}
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	for _, icmp := range []bool{false, true} {
		dm := r.t.control.DERPMap.Clone()
		for _, region := range dm.Regions {
			region.RegionName = fmt.Sprintf("Fallback %t", icmp)
			for _, relay := range region.Nodes {
				relay.CanPort80 = true
				relay.CertName = r.t.derpCertPin
				if !icmp {
					relay.STUNPort = -1
				}
			}
		}
		dm.Regions[failedHTTPS.RegionID] = failedHTTPS
		if !r.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{DERPMap: dm}) {
			return fmt.Errorf("inject fallback DERP map")
		}
		wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
		err := sys.WaitFor(wait, func() (bool, error) {
			status, body, err := n.localAPIRequest(wait, "GET", "/localapi/v0/derpmap", "")
			return status == 200 && strings.Contains(body, fmt.Sprintf("Fallback %t", icmp)), err
		})
		cancel()
		if err != nil {
			return err
		}
		if err := netcheckFallbackReport(r, n, icmp); err != nil {
			return err
		}
	}
	return nil
}

func netcheckFallbackReport(r scenarioRun, n *node, icmp bool) error {
	out, stderr, err := netcheckWithHosts(r, n, netcheckPortalHosts, "--bind-address=192.0.2.77", "--format=json-line", "--verbose")
	if err != nil {
		return fmt.Errorf("fallback netcheck: stdout %q, stderr %q, %v", out, stderr, err)
	}
	var report struct {
		UDP, IPv4, ICMPv4, CaptivePortal bool
		PreferredDERP                    int
		RegionLatency                    map[string]int
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		return err
	}
	if report.UDP || !report.IPv4 || report.ICMPv4 != icmp || !report.CaptivePortal ||
		report.PreferredDERP != 1 || report.RegionLatency["1"] <= 0 {
		return fmt.Errorf("unexpected fallback netcheck result: %s\nstderr: %s", out, stderr)
	}
	report.RegionLatency["1"] = 1
	r.record("netcheck-fallback", report)
	return netcheckVerbose(r, stderr)
}

func netcheckVerbose(r scenarioRun, stderr string) error {
	if !strings.Contains(stderr, "netcheck: [v1] report: ") {
		return fmt.Errorf("missing verbose netcheck report: %s", stderr)
	}
	// STUN, port mapping and portal checks run concurrently. Compare every line,
	// including duplicate attempts, while allowing their scheduling to differ.
	timestamp := regexp.MustCompile(`(?m)^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d `)
	elapsed := regexp.MustCompile(`(GetReport took |ICMP latency of .+\): )\S+|([0-9]+v[46]:)[0-9]+(?:ms|s)`)
	lines := timestamp.ReplaceAllString(strings.TrimSpace(stderr), "")
	lines = elapsed.ReplaceAllString(lines, "${1}${2}<duration>")
	if strings.Contains(lines, "DetectCaptivePortal(found=true") {
		// The reference iterates over a map and stops at the first interface that
		// sees the captive portal. Linux routes the requests the same way for both.
		iface := regexp.MustCompile(`(on interface |ifName=)[^\s)]+`)
		lines = iface.ReplaceAllString(lines, "${1}<interface>")
	}
	entries := strings.Split(lines, "\n")
	sort.Strings(entries)
	r.record("netcheck-verbose", entries)
	return nil
}
