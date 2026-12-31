// Compare omitted router startup, CLI errors, health and kernel configuration.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/firewall"
)

// omittedRouter is a build that cannot set up the kernel router, and why it says it cannot.
type omittedRouter struct {
	name  string
	env   []string // the daemon's extra environment
	cause string   // the startup diagnostic its log must hold
}

func init() {
	for _, c := range []omittedRouter{
		{name: "omit-osrouter", cause: "router: tailscaled was built without OSRouter support"},
		{name: "omit-iptables", env: []string{"TS_DEBUG_FIREWALL_MODE=iptables"},
			cause: "router.Up: setting netfilter mode: could not create new netfilter: iptables disabled in build"},
	} {
		register(scenarioDef{name: c.name, nodes: 1, byName: true,
			run: standaloneRun(func(ctx context.Context, impl pairing, out string, lines *strings.Builder) error {
				return runOmittedRouter(ctx, c, impl, out, lines)
			})})
	}
}

func runOmittedRouter(ctx context.Context, c omittedRouter, impl pairing, out string, lines *strings.Builder) error {
	name := c.name
	n, err := newNode(0, out)
	if err != nil {
		return err
	}
	t, err := newTopology(ctx, 1)
	if err != nil {
		return err
	}
	defer t.close()
	norm := newNormalizer(out, t.url)
	record := func(key string, value any) {
		fmt.Fprintf(lines, "%s: %s\n", key, norm.text(jsonText(value)))
	}
	n.env = c.env
	if err := n.launch(ctx, impl); err != nil {
		return err
	}
	defer n.stop()
	select {
	case <-n.done:
		record("daemon.exit", n.cmd.ProcessState.ExitCode())
	case <-time.After(10 * time.Second):
		return fail("%s: daemon did not reject TUN startup", name)
	case <-ctx.Done():
		return ctx.Err()
	}
	log, err := os.ReadFile(filepath.Join(out, "node0.log"))
	if err != nil {
		return err
	}
	cause := c.cause
	if !strings.Contains(string(log), cause) {
		return fail("%s: missing startup diagnostic %q", name, cause)
	}
	record("daemon.error", cause)
	for _, args := range [][]string{
		loginArgs([]string{"up"}, t.url, loginOptions{hostname: n.hostname(), timeout: 3 * time.Second}),
		{"status"}, {"status", "--json"}, {"ping", "--c=1", "--timeout=1s", "100.64.0.1"},
	} {
		stdout, stderr, code, err := n.cli(ctx, args...)
		if err != nil {
			return err
		}
		record("cli", cliResult{Args: args, Stdout: stdout, Stderr: stderr, Exit: code})
	}
	if err := omittedRouterSnapshot(scenarioRun{ctx: ctx, record: record}, n); err != nil {
		return err
	}
	if impl.daemon == oursImpl {
		usage, sampleErr := n.memory.Finish()
		if sampleErr != nil && !errors.Is(sampleErr, os.ErrNotExist) {
			return sampleErr
		}
		report := fmt.Sprintf("startup samples: %s; daemon exited before final sample\n", usage)
		return errors.Join(usage.CheckAgainst(n.ceiling), os.WriteFile(filepath.Join(out, "rss.txt"), []byte(report), 0644))
	}
	return nil
}

func omittedRouterSnapshot(r scenarioRun, n *node) error {
	for _, family := range []string{"-4", "-6"} {
		routes, err := policyRoutes(r.ctx, n, family)
		if err != nil {
			return err
		}
		var selected []string
		for _, line := range strings.Split(strings.TrimSpace(routes), "\n") {
			if strings.Contains(line, "dev ts0") || isTailnetRoute(line) {
				selected = append(selected, line)
			}
		}
		r.record(family+".route", selected)
		rules, err := policyRules(r.ctx, n, family)
		if err != nil {
			return err
		}
		r.record(family+".rule", strings.Split(strings.TrimSpace(rules), "\n"))
	}
	rules, err := firewall.Snapshot(r.ctx, n.netns(), firewall.AllTools)
	if err != nil {
		return err
	}
	r.record("firewall", rules)
	return nil
}
