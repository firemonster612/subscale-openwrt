// Read Linux policy routes and rules for scenario observations.

package scenario

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"subscale/harness/sys"
)

const tailnetTable = "52"

func policyRoutes(ctx context.Context, n *node, family string) (string, error) {
	return ipOutput(ctx, n, family, "route", "show", "table", "all")
}

func policyRules(ctx context.Context, n *node, family string) (string, error) {
	return ipOutput(ctx, n, family, "rule", "show")
}

func ipOutput(ctx context.Context, n *node, args ...string) (string, error) {
	raw, err := sys.InNetns(ctx, n.netns(), append([]string{"ip"}, args...)...).Output()
	if err != nil {
		return "", fmt.Errorf("ip %v: %w", args, err)
	}
	return string(raw), nil
}

func isTailnetRoute(line string) bool {
	return strings.Contains(line, "table "+tailnetTable)
}

// table52 retains table 52 in kernel order for both families, then every rule.
func table52(ctx context.Context, n *node) (string, error) {
	var out strings.Builder
	for _, family := range []string{"-4", "-6"} {
		routes, err := policyRoutes(ctx, n, family)
		if err != nil {
			return "", err
		}
		for line := range strings.SplitSeq(routes, "\n") {
			if isTailnetRoute(line) {
				out.WriteString(strings.TrimSpace(line) + "\n")
			}
		}
	}
	for _, family := range []string{"-4", "-6"} {
		rules, err := policyRules(ctx, n, family)
		if err != nil {
			return "", err
		}
		for line := range strings.SplitSeq(rules, "\n") {
			out.WriteString(strings.TrimSpace(line) + "\n")
		}
	}
	return out.String(), nil
}

func sortedTableRoutes(ctx context.Context, n *node, family, table string) ([]string, error) {
	out, err := policyRoutes(ctx, n, family)
	if err != nil {
		return nil, err
	}
	routes := tableLines(out, "table", table)
	slices.Sort(routes)
	return routes, nil
}

func tableLines(out, keyword, table string) []string {
	lines := []string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 1; i < len(fields); i++ {
			if fields[i-1] == keyword && fields[i] == table {
				lines = append(lines, strings.Join(fields, " "))
				break
			}
		}
	}
	return lines
}

// kernelPing records whether three pings from n's netns reach ip.
func kernelPing(r scenarioRun, n *node, ip string, label string) {
	pingCtx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	err := sys.InNetns(pingCtx, n.netns(), "ping", "-c", "3", "-W", "2", ip).Run()
	r.record(fmt.Sprintf("node%d.kernel-ping-%s", n.index, label), err == nil)
}

// waitRoutes waits until n's table 52 satisfies ready, then records it.
func waitRoutes(r scenarioRun, n *node, label string, ready func(string) bool) error {
	waitCtx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	var routes string
	err := sys.WaitFor(waitCtx, func() (bool, error) {
		var err error
		routes, err = table52(waitCtx, n)
		return err == nil && ready(routes), err
	})
	if err != nil {
		return fail("node%d waiting for %s routes: %v\n%s", n.index, label, err, routes)
	}
	r.record(fmt.Sprintf("node%d.routes-%s", n.index, label), routes)
	return nil
}
