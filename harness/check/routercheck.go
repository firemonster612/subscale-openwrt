// Compare the C router's kernel state with the pinned Linux router in fresh netns.

package check

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/wgengine/router"
	_ "tailscale.com/wgengine/router/osrouter"

	"subscale/harness/diff"
	"subscale/harness/sys"
)

var routerIfindex = regexp.MustCompile(`(?m)^\d+: `)
var routerLink = regexp.MustCompile(`<[^>]+> mtu \d+`)

func routerSnapshot(ctx context.Context, ns string) (string, error) {
	var state strings.Builder
	for _, args := range [][]string{
		{"-4", "-o", "addr"}, {"-6", "-o", "addr"}, {"-d", "link", "show", "tailscale0"},
		{"rule"}, {"-6", "rule"}, {"route", "show", "table", "all"}, {"-6", "route", "show", "table", "all"},
	} {
		out, err := exec.CommandContext(ctx, "ip", append([]string{"-n", ns}, args...)...).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("snapshot %v: %w: %s", args, err, out)
		}
		text := routerIfindex.ReplaceAllString(string(out), "")
		if args[0] == "-d" {
			text = routerLink.FindString(text) + "\n"
		}
		var lines []string
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			// Link-local addresses derive from namespace-specific interface identity.
			if strings.Contains(line, "inet6 fe80:") || strings.HasPrefix(line, "fe80::/64 dev tailscale0 ") || strings.HasPrefix(line, "local fe80:") {
				continue
			}
			lines = append(lines, line)
		}
		sort.Strings(lines)
		fmt.Fprintf(&state, "%s\n%s\n", strings.Join(args, " "), strings.Join(lines, "\n"))
	}
	return state.String(), nil
}

func init() {
	registerModes("routercheck", modes{
		"":                           routerMode(routercheckAll),
		"missing-ip6tables":          routerMode(routercheckMissingIP6Tables),
		"-reference":                 func(context.Context) error { return routerReference() },
		"-local-addresses-reference": printLocalAddresses,
	})
}

// routerMode runs fn under the check's deadline with this binary's path, which the
// reference workers re-execute.
func routerMode(fn func(ctx context.Context, self string) error) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		self, err := os.Executable()
		if err != nil {
			return err
		}
		return fn(ctx, self)
	}
}

func routercheckAll(ctx context.Context, self string) error {
	for _, v6 := range []bool{true, false} {
		if err := routercheckRun(ctx, self, v6); err != nil {
			return err
		}
	}
	return routercheckMissingIP6Tables(ctx, self)
}

// printLocalAddresses prints the reference's local endpoint addresses, one per line.
func printLocalAddresses(context.Context) error {
	regular, _, err := netmon.LocalAddresses()
	if err != nil {
		return err
	}
	for _, addr := range regular {
		fmt.Println(addr)
	}
	return nil
}

func routercheckMissingIP6Tables(ctx context.Context, self string) error {
	dir, err := os.MkdirTemp("", "iptables-only-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	iptables, err := exec.LookPath("iptables")
	if err != nil {
		return err
	}
	if err := os.Symlink(iptables, filepath.Join(dir, "iptables")); err != nil {
		return err
	}
	env := []string{"PATH=" + dir, "TS_DEBUG_FIREWALL_MODE=iptables"}
	var snapshots [2]string
	for i, binary := range []string{self, sys.NativeBinary("routercheck")} {
		ns := fmt.Sprintf("tsrouter-%d-ipt%d", os.Getpid(), i)
		if err := sys.IP(ctx, "netns", "add", ns); err != nil {
			return err
		}
		defer sys.IP(context.Background(), "netns", "del", ns)
		var args []string
		if i == 0 {
			args = []string{"routercheck", "-reference"}
		}
		w, err := startRouterWorker(ctx, ns, binary, env, args...)
		if err != nil {
			return err
		}
		defer w.stop()
		cfg := router.Config{LocalAddrs: prefixes("100.64.0.1/32", "fd7a:115c:a1e0::1/128"), Routes: prefixes("192.0.2.0/24", "2001:db8::/32")}
		if out, err := w.set(ctx, routerSet(cfg)); out != "OK" || err != nil {
			return fmt.Errorf("configure router without ip6tables: %s: %v", out, err)
		}
		snapshots[i], err = routerSnapshot(ctx, ns)
		if err != nil {
			return err
		}
	}
	if diff.Print(snapshots[0], snapshots[1]) {
		return fmt.Errorf("router configured IPv6 without ip6tables")
	}
	fmt.Println("PASS routercheck skips tunnel IPv6 when ip6tables is missing")
	return nil
}

func checkLocalAddresses(ctx context.Context, ns, self string) error {
	if err := sys.IP(ctx, "-n", ns, "link", "add", "ptp0", "type", "dummy"); err != nil {
		return err
	}
	defer sys.IP(context.Background(), "-n", ns, "link", "del", "ptp0")
	if err := sys.IP(ctx, "-n", ns, "link", "set", "ptp0", "up"); err != nil {
		return err
	}
	if err := sys.IP(ctx, "-n", ns, "-6", "addr", "add", "2001:db8::1", "peer", "2001:db8::2/128", "dev", "ptp0", "nodad"); err != nil {
		return err
	}
	if err := wantLocalAddresses(ctx, ns, "2001:db8::1"); err != nil {
		return fmt.Errorf("point-to-point local address: %w", err)
	}
	fmt.Println("PASS routercheck IPv6 point-to-point local endpoint")

	for i, name := range []string{"ztqa", "wt0", "wt01"} {
		if err := sys.IP(ctx, "-n", ns, "link", "add", name, "type", "dummy"); err != nil {
			return err
		}
		defer sys.IP(context.Background(), "-n", ns, "link", "del", name)
		if err := sys.IP(ctx, "-n", ns, "link", "set", name, "up"); err != nil {
			return err
		}
		if err := sys.IP(ctx, "-n", ns, "addr", "add", fmt.Sprintf("192.0.2.%d/24", i+1), "dev", name); err != nil {
			return err
		}
	}
	if err := wantLocalAddresses(ctx, ns, "192.0.2.3\n2001:db8::1"); err != nil {
		return fmt.Errorf("overlay interface filter: %w", err)
	}
	fmt.Println("PASS routercheck ZeroTier and NetBird local endpoint filters")

	for _, addr := range []string{"2001:db8:1::1/64", "2001:db8:1::4/64", "2001:db8:1::2/64", "2001:db8:1::3/64", "2001:db8:2::1/64"} {
		if err := sys.IP(ctx, "-n", ns, "-6", "addr", "add", addr, "dev", "ptp0", "nodad"); err != nil {
			return err
		}
	}
	cmd := sys.InNetns(ctx, ns, self, "routercheck", "-local-addresses-reference")
	want, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("reference local addresses: %w: %s", err, want)
	}
	if err := wantLocalAddresses(ctx, ns, strings.TrimSpace(string(want))); err != nil {
		return fmt.Errorf("IPv6 addresses per subnet: %w", err)
	}
	fmt.Println("PASS routercheck IPv6 local endpoint limit per subnet")
	return nil
}

func wantLocalAddresses(ctx context.Context, ns, want string) error {
	out, err := sys.InNetns(ctx, ns, sys.NativeBinary("routercheck"), "-local-addresses").CombinedOutput()
	if got := strings.TrimSpace(string(out)); err != nil || got != want {
		return fmt.Errorf("local addresses got %q, want %q (%v)", got, want, err)
	}
	return nil
}

// routerStep is one configuration both routers apply, and the dials whose
// route the C router must then report: "<addr> <1 if through the TUN, else 0>".
type routerStep struct {
	name, command string
	dials         []string
	// addStale gives both TUNs stale addresses before the step, which applying it must sweep.
	addStale bool
	// packetRoundTrip sends a packet through the C router's TUN after the step applies.
	packetRoundTrip bool
}

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

var routerSubnets = router.Config{
	LocalAddrs:       prefixes("100.64.0.1/32", "fd7a:115c:a1e0::1/128"),
	Routes:           prefixes("100.64.0.2/32", "fd7a:115c:a1e0::2/128", "192.168.0.0/16", "2001:db8::/32"),
	LocalRoutes:      prefixes("192.168.1.0/24", "2001:db8:1::/48"),
	SNATSubnetRoutes: true, StatefulFiltering: true,
}

var routerSteps = []routerStep{
	{name: "up", dials: []string{"100.64.0.1 0"}},
	{name: "addresses", command: routerSet(router.Config{LocalAddrs: prefixes("100.64.0.1/32", "fd7a:115c:a1e0::1/128")}),
		dials: []string{"100.64.0.1 1", "fd7a:115c:a1e0::1 1", "198.18.0.99 0"}},
	{name: "subnets", command: routerSet(routerSubnets), packetRoundTrip: true,
		dials: []string{"100.64.0.2 1", "192.168.0.7 1", "192.168.1.7 0", "2001:db8::7 1", "2001:db8:1::7 0"}},
	{name: "unchanged", command: routerSet(routerSubnets)},
	{name: "changed", addStale: true, command: routerSet(router.Config{
		LocalAddrs:  prefixes("100.64.0.3/32", "fd7a:115c:a1e0::3/128"),
		Routes:      prefixes("100.64.0.2/32", "192.168.0.0/16"),
		LocalRoutes: prefixes("192.168.2.0/24"),
	}), dials: []string{"100.64.0.1 0", "100.64.0.3 1", "192.168.1.7 1", "192.168.2.7 0"}},
	{name: "nil", command: routerSetNil, dials: []string{"100.64.0.3 0", "192.168.0.7 0"}},
	{name: "readd", command: routerSet(router.Config{
		LocalAddrs:  prefixes("100.64.0.4/32", "fd7a:115c:a1e0::4/128", "192.0.2.7/24"),
		Routes:      prefixes("0.0.0.0/0", "::/0"),
		LocalRoutes: prefixes("192.168.0.0/16"),
	}), dials: []string{"8.8.8.8 1", "2001:4860:4860::8888 1", "192.168.1.7 0", "192.0.2.7 1"}},
	{name: "closed", command: routerClose, dials: []string{"8.8.8.8 0", "100.64.0.4 0"}},
}

// routerPair is the reference and C routers, each in its own namespace.
type routerPair struct {
	names     [2]string // reference, then C
	ref, ours *routerWorker
}

func routercheckRun(ctx context.Context, self string, v6 bool) error {
	r := routerPair{names: [2]string{fmt.Sprintf("tsrouter-%d-ref", os.Getpid()), fmt.Sprintf("tsrouter-%d-c", os.Getpid())}}
	for _, ns := range r.names {
		if err := sys.IP(ctx, "netns", "add", ns); err != nil {
			return err
		}
		defer sys.IP(context.Background(), "netns", "del", ns)
		settings := []string{"net.ipv6.conf.default.accept_dad=0"}
		if !v6 {
			settings = append(settings, "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1")
		}
		if err := sys.Sysctl(ctx, ns, settings...); err != nil {
			return err
		}
	}
	if v6 {
		if err := checkLocalAddresses(ctx, r.names[1], self); err != nil {
			return err
		}
	}
	var err error
	if r.ref, err = startRouterWorker(ctx, r.names[0], self, nil, "routercheck", "-reference"); err != nil {
		return err
	}
	defer r.ref.stop()
	if r.ours, err = startRouterWorker(ctx, r.names[1], sys.NativeBinary("routercheck"), nil); err != nil {
		return err
	}
	defer r.ours.stop()
	if v6 {
		if out, err := r.ours.set(ctx, routerHealth); err != nil || out != "OK" {
			return fmt.Errorf("router reconcile health warning: %q (%v)", out, err)
		}
		fmt.Println("PASS routercheck route reconcile warning appears and clears")
	} else if err := r.checkRetainedCleanup(ctx); err != nil {
		return err
	}
	for _, step := range routerSteps {
		if err := r.step(ctx, step, v6); err != nil {
			return err
		}
		fmt.Printf("PASS routercheck IPv6=%v %s\n", v6, step.name)
	}
	if err := r.ours.stop(); err != nil {
		return fmt.Errorf("c router exit: %w", err)
	}
	return r.ref.stop()
}

// checkRetainedCleanup checks that failed IPv6 deletions never crowd out a new desired address.
func (r routerPair) checkRetainedCleanup(ctx context.Context) error {
	for i := 1; i <= 34; i++ {
		cfg := router.Config{LocalAddrs: prefixes(fmt.Sprintf("fd7a:115c:a1e0::%x/128", i))}
		if i == 34 {
			cfg.LocalAddrs = prefixes("100.64.0.77/32")
		}
		want, got, err := r.set(ctx, routerSet(cfg))
		if err != nil || got != want {
			return fmt.Errorf("retained cleanup step %d: reference %s, C %s, %v", i, want, got, err)
		}
	}
	if differ, err := r.snapshotsDiffer(ctx); err != nil || differ {
		return fmt.Errorf("retained cleanup rejected new IPv4 address: %v", err)
	}
	fmt.Println("PASS routercheck bounded failed cleanup admits IPv4")
	return nil
}

// set sends command to both routers and returns their results.
func (r routerPair) set(ctx context.Context, command string) (want, got string, err error) {
	if want, err = r.ref.set(ctx, command); err != nil {
		return "", "", fmt.Errorf("reference: %w", err)
	}
	if got, err = r.ours.set(ctx, command); err != nil {
		return "", "", fmt.Errorf("c: %w", err)
	}
	return want, got, nil
}

// snapshotsDiffer prints and reports any difference in the two namespaces' kernel state.
func (r routerPair) snapshotsDiffer(ctx context.Context) (bool, error) {
	want, err := routerSnapshot(ctx, r.names[0])
	if err != nil {
		return false, err
	}
	got, err := routerSnapshot(ctx, r.names[1])
	if err != nil {
		return false, err
	}
	return diff.Print(want, got), nil
}

func (r routerPair) step(ctx context.Context, step routerStep, v6 bool) error {
	if step.addStale {
		if err := r.addStaleAddresses(ctx, v6); err != nil {
			return err
		}
	}
	if step.command != "" {
		want, got, err := r.set(ctx, step.command)
		if err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
		if got != want {
			return fmt.Errorf("%s result: reference %s, C %s", step.name, want, got)
		}
		if step.packetRoundTrip {
			if result, err := r.ours.set(ctx, routerPacket); err != nil || result != "OK" {
				return fmt.Errorf("TUN packet round trip: %s, %v", result, err)
			}
		}
	}
	differ, err := r.snapshotsDiffer(ctx)
	if err != nil {
		return err
	}
	if differ {
		return fmt.Errorf("routercheck IPv6=%v step=%s differs", v6, step.name)
	}
	if !v6 {
		return nil
	}
	for _, dial := range step.dials {
		if result, err := r.ours.set(ctx, routerDial+" "+dial); err != nil || result != "OK" {
			return fmt.Errorf("dial route step=%s probe=%s: %s %v", step.name, dial, result, err)
		}
	}
	return nil
}

// addStaleAddresses gives both TUNs addresses a restarted router must sweep:
// Tailscale orphans go, while CGNAT addresses reserved for ChromeOS and
// unrelated addresses stay.
func (r routerPair) addStaleAddresses(ctx context.Context, v6 bool) error {
	stale := []string{"100.64.0.99/32", "100.115.92.1/32", "172.31.0.1/32"}
	if v6 {
		stale = append(stale, "fd7a:115c:a1e0::99/128")
	}
	for _, ns := range r.names {
		for _, addr := range stale {
			if err := sys.IP(ctx, "-n", ns, "addr", "add", addr, "dev", "tailscale0"); err != nil {
				return err
			}
		}
	}
	return nil
}
