// Kill a daemon that installed DNS, firewall and routing state, then compare what
// tailscaled --cleanup leaves, as the firmware's init script runs it on every start and stop.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"

	"subscale/harness/firewall"
	"subscale/harness/sys"
)

func init() { register(scenarioDef{name: "cleanup", nodes: 1, run: standaloneRun(runCleanup)}) }

// The log lines tailscaled --cleanup writes about its own work, after the timestamp.
var cleanupLogPrefixes = []string{`dns: using "`, "creating dns cleanup", "dns down", "dns: close",
	"router: ", "cleanup: ", "linuxfw: ", "netfilter: "}

type cleanupCase struct {
	name, firewall string
	persistentTUN  bool
}

// Each case kills the daemon of the pairing's daemon side, then runs --cleanup with the
// tailscaled of its CLI side, so the cross pairings clean up after the other implementation.
// A persistent TUN outlives the daemon, keeping its addresses for --cleanup to remove.
func runCleanup(ctx context.Context, impl pairing, out string, lines *strings.Builder) error {
	for _, c := range []cleanupCase{
		{name: "nftables", firewall: "nftables"},
		{name: "iptables-persistent-tun", firewall: "iptables", persistentTUN: true},
	} {
		record := func(key string, value any) { fmt.Fprintf(lines, "%s.%s: %s\n", c.name, key, jsonText(value)) }
		r := scenarioRun{ctx: ctx, out: filepath.Join(out, c.name), record: record}
		if err := runCleanupCase(r, impl, c); err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
	}
	return nil
}

func runCleanupCase(r scenarioRun, impl pairing, c cleanupCase) (err error) {
	ctx, out := r.ctx, r.out
	t, err := newTopology(ctx, 1)
	if err != nil {
		return err
	}
	defer t.close()
	t.control.MagicDNSDomain = "example.ts.net"
	t.control.DNSConfig = &tailcfg.DNSConfig{Proxied: true, Domains: []string{"example.ts.net"},
		Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.53"}}}
	n, err := newNode(0, out)
	if err != nil {
		return err
	}
	if err := prepareDNSOS(n, dnsOSPlain); err != nil {
		return err
	}
	path, err := cleanupPath(n)
	if err != nil {
		return err
	}
	// The firmware's TUN name and fixed port, so --cleanup needs no flags and rules keep their port.
	n.tun, n.port = "", defaultDaemonPort
	n.env = []string{"TS_DEBUG_FIREWALL_MODE=" + c.firewall, path}
	if c.persistentTUN {
		if err := sys.IP(ctx, "-n", n.netns(), "tuntap", "add", "dev", routerTUN, "mode", "tun"); err != nil {
			return err
		}
	}
	if err := n.start(ctx, impl); err != nil {
		return err
	}
	killed := false
	defer func() {
		if !killed {
			n.stop()
		}
	}()
	if _, stderr, code, err := n.cli(ctx, loginArgs([]string{"up"}, t.url, loginOptions{
		hostname: n.hostname(), acceptDNS: true, netfilter: "on", timeout: 20 * time.Second,
	})...); err != nil || code != 0 {
		return fmt.Errorf("tailscale up: exit %d: %s: %v", code, stderr, err)
	}
	view := firewall.AllTools
	if c.firewall == "nftables" { // iptables-save rejects tables of native nftables rules.
		view = firewall.NativeNFTables
	}
	if err := cleanupWaitForState(ctx, n, view); err != nil {
		return err
	}
	if impl.daemon == oursImpl {
		report, err := n.finishMemory()
		if writeErr := os.WriteFile(filepath.Join(out, "rss.txt"), []byte(report), 0o644); writeErr != nil {
			return writeErr
		}
		if err != nil {
			return fmt.Errorf("daemon RSS: %w", err)
		}
	}
	// SIGKILL, so the daemon restores nothing itself.
	killed = true
	_ = n.kill()
	if err := cleanupWaitForLinkdown(ctx, n); err != nil {
		return err
	}
	if err := cleanupRecordState(r, n, "killed", view); err != nil {
		return err
	}
	// A second run finds nothing left to remove.
	for _, phase := range []string{"cleanup", "cleanup-again"} {
		if err := cleanupRun(r, n, path, phase); err != nil {
			return err
		}
		if err := cleanupRecordState(r, n, phase, view); err != nil {
			return err
		}
	}
	return nil
}

// A PATH like the router's: the firewall tools and no resolvconf, whose presence would turn
// --cleanup to openresolv mode once resolv.conf carries Tailscale's header. The node's private
// /etc hides /etc/alternatives, so link the tools' real executables.
func cleanupPath(n *node) (string, error) {
	if err := os.Remove(filepath.Join(n.dir, "dns-bin", "resolvconf")); err != nil {
		return "", err
	}
	bin := filepath.Join(n.dir, "cleanup-bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		return "", err
	}
	for _, name := range []string{"iptables", "ip6tables", "nft", "ip"} {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", err
		}
		if path, err = filepath.EvalSymlinks(path); err != nil {
			return "", err
		}
		if err := os.Symlink(path, filepath.Join(bin, name)); err != nil {
			return "", err
		}
	}
	return "PATH=" + bin + ":/usr/local/bin:/usr/bin:/bin", nil
}

// Wait until the daemon has written resolv.conf, addressed the TUN and installed its chains.
func cleanupWaitForState(ctx context.Context, n *node, view firewall.View) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		f, err := dnsOSPlain.file(n, "resolv.conf")
		if err != nil || !strings.Contains(f.contents(), "100.100.100.100") {
			return false, err
		}
		addrs, err := inspectNetns(ctx, n, "ip", "-4", "addr", "show", "dev", routerTUN)
		if err != nil || !strings.Contains(addrs, "inet 100.") {
			return false, nil
		}
		rules, err := firewall.Snapshot(ctx, n.netns(), view)
		if err != nil || !strings.Contains(rules, "ts-input") {
			return false, err
		}
		return cleanupRoutingReady(ctx, n)
	})
	if err != nil {
		return fmt.Errorf("waiting for DNS, address and firewall: %w", err)
	}
	return nil
}

func cleanupRoutingReady(ctx context.Context, n *node) (bool, error) {
	for _, family := range []string{"-4", "-6"} {
		routes, err := sortedTableRoutes(ctx, n, family, tailnetTable)
		if err != nil || len(routes) == 0 {
			return false, err
		}
		rules, err := policyRules(ctx, n, family)
		if err != nil {
			return false, err
		}
		if !strings.Contains(rules, "lookup "+tailnetTable) {
			return false, nil
		}
	}
	return true, nil
}

// A persistent TUN's routes stay after its daemon dies; the kernel marks them linkdown once the
// dropped carrier is processed, which can take a while under load.
func cleanupWaitForLinkdown(ctx context.Context, n *node) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		for _, family := range []string{"-4", "-6"} {
			routes, err := sortedTableRoutes(ctx, n, family, tailnetTable)
			if err != nil {
				return false, err
			}
			for _, route := range routes {
				if !strings.Contains(route, " linkdown") {
					return false, nil
				}
			}
		}
		return true, nil
	})
	if err != nil {
		return fmt.Errorf("waiting for table 52 routes to go linkdown: %w", err)
	}
	return nil
}

// Run tailscaled --cleanup in the node's network and mount namespaces, as the init script does.
func cleanupRun(r scenarioRun, n *node, path, phase string) error {
	bin, err := sys.ImplBinary(n.impl.cli.String(), "tailscaled")
	if err != nil {
		return err
	}
	cmd := sys.InNetns(r.ctx, n.netns(), slices.Concat(n.launcher, []string{bin, "--cleanup"})...)
	cmd.Env = append(sys.DaemonEnv(n.dir), path)
	output, err := cmd.CombinedOutput()
	if writeErr := os.WriteFile(filepath.Join(n.dir, phase+".log"), output, 0o644); writeErr != nil {
		return writeErr
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return fmt.Errorf("tailscaled --cleanup: %w", err)
	}
	logs := []string{}
	for _, line := range strings.Split(string(output), "\n") {
		for _, prefix := range cleanupLogPrefixes {
			if at := strings.Index(line, prefix); at >= 0 {
				logs = append(logs, line[at:])
				break
			}
		}
	}
	r.record(phase+".exit", cmd.ProcessState.ExitCode())
	r.record(phase+".log", logs)
	return nil
}

// Record the resolver files, every firewall table, the policy rules, route table 52 and the TUN.
func cleanupRecordState(r scenarioRun, n *node, phase string, view firewall.View) error {
	for _, name := range []string{"resolv.conf", "resolv.pre-tailscale-backup.conf"} {
		value, err := dnsOSPlain.file(n, name)
		if err != nil {
			return err
		}
		r.record(phase+"."+name, value)
	}
	rules, err := firewall.Snapshot(r.ctx, n.netns(), view)
	if err != nil {
		return err
	}
	r.record(phase+".firewall", strings.Split(strings.TrimSpace(rules), "\n"))
	for _, family := range []string{"-4", "-6"} {
		rules, err := policyRules(r.ctx, n, family)
		if err != nil {
			return err
		}
		routes, err := sortedTableRoutes(r.ctx, n, family, tailnetTable)
		if err != nil {
			return err
		}
		r.record(phase+".ipv"+family[1:]+".rules", strings.Split(strings.TrimSpace(rules), "\n"))
		r.record(phase+".ipv"+family[1:]+".table52", routes)
	}
	links, err := inspectNetns(r.ctx, n, "ip", "-j", "addr", "show")
	if err != nil {
		return err
	}
	return routerRecordTUN(r, links, phase)
}
