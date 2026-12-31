// Compare firewall rules installed by real daemons.

package scenario

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"

	"subscale/harness/firewall"
	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "netfilter", nodes: 1, run: standaloneRun(runNetfilter)})
}

func runNetfilter(ctx context.Context, impl pairing, out string, lines *strings.Builder) error {
	for _, tools := range firewallToolSets {
		if err := runNetfilterCase(ctx, impl, filepath.Join(out, tools.name), tools, lines); err != nil {
			return err
		}
	}
	return nil
}

// firewallTools is one set of firewall programs the daemon finds on its PATH.
type firewallTools struct {
	name          string // the case's directory and transcript prefix
	iptables, nft bool
	// fw4 seeds the tables OpenWrt's fw4 owns, and a stale ts-filter table.
	fw4 bool
}

var firewallToolSets = []firewallTools{
	{name: "iptables-only", iptables: true},
	{name: "both", iptables: true, nft: true},
	{name: "nftables-only", nft: true},
	{name: "nftables-fw4", nft: true, fw4: true},
}

// Set the daemon's executable view and seed existing nftables objects.
func prepareNetfilter(ctx context.Context, n *node, tools firewallTools) error {
	// A private PATH sets the availability, and a fixed UDP port lets rules
	// retain the daemon's literal arguments without normalizing port numbers.
	dir := n.dir
	n.port = defaultDaemonPort
	n.env = append(n.env, "PATH="+filepath.Join(dir, "firewall-bin"), "TS_DEBUG_FIREWALL_MODE=")
	if err := os.Mkdir(filepath.Join(dir, "firewall-bin"), 0755); err != nil {
		return err
	}
	for _, name := range []string{"iptables", "ip6tables", "nft"} {
		if name == "nft" && !tools.nft || name != "nft" && !tools.iptables {
			continue
		}
		target, err := exec.LookPath(name)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, filepath.Join(dir, "firewall-bin", name)); err != nil {
			return err
		}
	}
	if tools.fw4 {
		cmd := sys.InNetns(ctx, n.netns(), "nft", "-f", "-")
		cmd.Stdin = strings.NewReader("table inet fw4 { chain input { type filter hook input priority filter; counter accept; }; " +
			"chain forward { type filter hook forward priority filter; counter accept; }; }\n" +
			"table ip filter { chain INPUT { type filter hook input priority -5; counter accept; }; " +
			"chain FORWARD { type filter hook forward priority -5; counter accept; }; }\n" +
			"table inet ts-filter { chain stale { counter accept; }; }\n")
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("fw4 fixture: %w: %s", err, output)
		}
	}
	return nil
}

// Exercise changes in mode, subnet routes, SNAT and stateful filtering.
func netfilterModes(ctx context.Context, t *topology, n *node,
	command func(...string) error, record func(string, func(string) bool) error) error {
	for i, c := range []struct {
		mode, routes   string
		snat, stateful bool
	}{
		{"on", "", true, false}, {"nodivert", "", true, false}, {"off", "", true, false},
		{"on", "192.0.2.0/24,2001:db8::/64", true, false},
		{"on", "192.0.2.0/24,2001:db8::/64", false, true},
		{"nodivert", "192.0.2.0/24,2001:db8::/64", false, false},
		{"nodivert", "192.0.2.0/24,2001:db8::/64", true, false},
		{"off", "192.0.2.0/24,2001:db8::/64", true, false},
		{"off", "192.0.2.0/24,2001:db8::/64", false, false},
		{"on", "", false, false}, {"off", "", false, false},
		{"nodivert", "", false, false}, {"on", "", true, false},
	} {
		err := command(loginArgs([]string{"up", "--reset"}, t.url, loginOptions{hostname: n.hostname(), netfilter: c.mode},
			fmt.Sprintf("--snat-subnet-routes=%t", c.snat), fmt.Sprintf("--stateful-filtering=%t", c.stateful), "--timeout=20s")...)
		if err != nil {
			return err
		}
		routes := "[]"
		if c.routes != "" {
			routes = `["192.0.2.0/24","2001:db8::/64"]`
		}
		if _, patchErr := n.patchPrefs(ctx, `{"AdvertiseRoutesSet":true,"AdvertiseRoutes":`+routes+`}`); patchErr != nil {
			return fmt.Errorf("advertise prefs: %w", patchErr)
		}
		if err := record(fmt.Sprintf("%d-%s", i, c.mode), func(snapshot string) bool {
			hasChains := strings.Contains(snapshot, "ts-input")
			if c.mode == "off" {
				return !hasChains
			}
			hasJumps := strings.Contains(snapshot, "jump ts-input") || strings.Contains(snapshot, "-j ts-input")
			hasSNAT := strings.Contains(strings.ToLower(snapshot), "masquerade")
			hasStateful := strings.Contains(snapshot, "! --ctstate RELATED,ESTABLISHED") || strings.Contains(snapshot, "ct state invalid,new")
			return hasChains && hasJumps == (c.mode == "on") && hasSNAT == c.snat && hasStateful == c.stateful
		}); err != nil {
			return err
		}
	}
	return nil
}

func runNetfilterCase(ctx context.Context, impl pairing, out string, tools firewallTools, lines *strings.Builder) (err error) {
	t, err := newTopology(ctx, 1)
	if err != nil {
		return err
	}
	defer t.close()
	n, err := newNode(0, out)
	if err != nil {
		return err
	}
	if err := prepareNetfilter(ctx, n, tools); err != nil {
		return err
	}
	if err := n.start(ctx, impl); err != nil {
		return err
	}
	stopped := false
	defer func() {
		if !stopped {
			n.stop()
		}
	}()
	command := func(args ...string) error {
		_, stderr, code, err := n.cli(ctx, args...)
		if err != nil || code != 0 {
			return fmt.Errorf("tailscale %v exit %d: %s: %v", args, code, stderr, err)
		}
		return nil
	}
	record := func(phase string, ready func(string) bool) error {
		view := firewall.AllTools
		if !tools.iptables {
			view = firewall.NativeNFTables
		}
		snapshot, err := waitFirewallSnapshot(ctx, n.netns(), view, ready)
		if err != nil {
			return fmt.Errorf("%s.%s firewall snapshot: %w\n%s", tools.name, phase, err, snapshot)
		}
		fmt.Fprintf(lines, "%s.%s: %s\n", tools.name, phase, jsonText(snapshot))
		return nil
	}
	if err := netfilterModes(ctx, t, n, command, record); err != nil {
		return err
	}
	if err := netfilterCGNAT(ctx, t, n); err != nil {
		return err
	}
	// With both tools present, control's capability picks the backend.
	if tools.iptables && tools.nft {
		if err := netfilterControlBackend(ctx, t, n); err != nil {
			return err
		}
		if err := netfilterDockerWarning(ctx, n); err != nil {
			return err
		}
	}
	if err := command("down"); err != nil {
		return err
	}
	if err := record("down", func(s string) bool { return !strings.Contains(s, "ts-input") }); err != nil {
		return err
	}
	// Exit must remove a live firewall too, independently of down's cleanup.
	if err := command("up"); err != nil {
		return err
	}
	if err := record("before-exit", func(s string) bool { return strings.Contains(s, "ts-input") && strings.Contains(s, "dport 41641") }); err != nil {
		return err
	}
	if impl.daemon == oursImpl {
		report, err := n.finishMemory()
		if err != nil {
			return fmt.Errorf("firewall RSS: %w", err)
		}
		if err := os.WriteFile(filepath.Join(out, "rss.txt"), []byte(report), 0644); err != nil {
			return err
		}
	}
	n.stop()
	stopped = true
	return record("exit", nil)
}

func waitFirewallSnapshot(ctx context.Context, ns string, view firewall.View, ready func(string) bool) (string, error) {
	if ready == nil {
		return firewall.Snapshot(ctx, ns, view)
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var snapshot string
	err := sys.WaitFor(wait, func() (bool, error) {
		current, err := firewall.Snapshot(wait, ns, view)
		if err != nil {
			return false, err
		}
		stable := current == snapshot
		snapshot = current
		return stable && ready(snapshot), nil
	})
	return snapshot, err
}

// Toggle the control capability while the same chains stay live.
func netfilterCGNAT(ctx context.Context, t *topology, n *node) error {
	key, err := t.registeredNodeKey(n)
	if err != nil {
		return err
	}
	capability := tailcfg.NodeCapMap{nodecap.DisableLinuxCGNATDropRule: nil}
	for _, optOut := range []bool{true, false} {
		caps := capability
		verdict := "return"
		if !optOut {
			caps = nil
			verdict = "drop"
		}
		t.control.SetNodeCapMap(key, caps)
		var rules string
		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := sys.WaitFor(wait, func() (bool, error) {
			out, err := sys.InNetns(ctx, n.netns(), "nft", "list", "chain", "ip", "filter", "ts-input").Output()
			rules = string(out)
			if err != nil {
				return false, err
			}
			if strings.Contains(rules, "100.115.92.0/23") == optOut ||
				strings.Count(rules, "100.64.0.0/10") != 1 {
				return false, nil
			}
			for _, line := range strings.Split(rules, "\n") {
				if strings.Contains(line, "100.64.0.0/10") {
					return strings.HasSuffix(line, " "+verdict), nil
				}
			}
			return false, nil
		})
		cancel()
		if err != nil {
			return fmt.Errorf("waiting for CGNAT %s: %w: %s", verdict, err, rules)
		}
	}
	return nil
}

func netfilterControlBackend(ctx context.Context, t *topology, n *node) error {
	key, err := t.registeredNodeKey(n)
	if err != nil {
		return err
	}
	for _, test := range []struct {
		cap  nodecap.Cap
		rule string
	}{
		{nodecap.LinuxMustUseNfTables, `iifname "ts0*" counter`},
		{nodecap.LinuxMustUseIPTables, `iifname "ts0" counter`},
	} {
		t.control.SetNodeCapMap(key, tailcfg.NodeCapMap{test.cap: nil})
		var rules string
		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := sys.WaitFor(wait, func() (bool, error) {
			out, err := sys.InNetns(ctx, n.netns(), "nft", "list", "chain", "ip", "filter", "ts-input").Output()
			if err != nil {
				// The old runner can have removed ts-input before the new one installs it.
				return false, nil
			}
			rules = string(out)
			return strings.Contains(rules, test.rule), nil
		})
		cancel()
		if err != nil {
			return fmt.Errorf("waiting for %s: %w: %s", test.cap, err, rules)
		}
	}
	return nil
}

func netfilterDockerWarning(ctx context.Context, n *node) error {
	if err := sys.IP(ctx, "-n", n.netns(), "link", "add", "docker0", "type", "dummy"); err != nil {
		return err
	}
	if err := sys.IP(ctx, "-n", n.netns(), "addr", "add", "172.17.0.1/16", "dev", "docker0"); err != nil {
		return err
	}
	if err := sys.IP(ctx, "-n", n.netns(), "link", "set", "docker0", "up"); err != nil {
		return err
	}
	const warning = "Stateful filtering is enabled and Docker was detected; this may prevent Docker containers on this host from resolving DNS and connecting to Tailscale nodes. See https://tailscale.com/s/stateful-docker"
	for _, test := range []struct {
		prefs string
		want  bool
	}{
		{`{"NoStatefulFilteringSet":true,"NoStatefulFiltering":false,"AdvertiseRoutesSet":true,"AdvertiseRoutes":["192.0.2.0/24"]}`, true},
		{`{"AdvertiseRoutesSet":true,"AdvertiseRoutes":[]}`, false},
	} {
		if _, err := n.patchPrefs(ctx, test.prefs); err != nil {
			return fmt.Errorf("configure Docker warning: %w", err)
		}
		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := sys.WaitFor(wait, func() (bool, error) {
			status, err := n.localAPI(ctx, localAPIStatusPath)
			return strings.Contains(status, warning) == test.want, err
		})
		cancel()
		if err != nil {
			return fmt.Errorf("expected Docker stateful filtering warning=%v: %w", test.want, err)
		}
	}
	if _, err := n.patchPrefs(ctx,
		`{"NoStatefulFilteringSet":true,"NoStatefulFiltering":true}`); err != nil {
		return fmt.Errorf("restore stateful filtering prefs: %w", err)
	}
	return nil
}
