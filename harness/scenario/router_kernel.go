// Observe rules, routes and link state that the firmware reads or modifies.

package scenario

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"subscale/harness/firewall"
	"subscale/harness/sys"
)

var (
	routerDrop       = regexp.MustCompile(`\bip saddr 100\.64\.0\.0/10\b.*\bdrop\b`)
	routerRuleHandle = regexp.MustCompile(` # handle ([0-9]+)$`)
	routerChainJump  = regexp.MustCompile(`\b(?:jump|goto) ts-[^ ]+`)
)

func routerKernelState(r scenarioRun, n *node, label string) error {
	output, err := inspectNetns(r.ctx, n, "nft", "-n", "list", "ruleset")
	if err != nil {
		return err
	}
	rules, drop := routerNFT(output)
	r.record(label+".nftables", rules)
	answer := "no"
	if drop != "" {
		answer = "yes"
	}
	r.record(label+".ts-input has a rule dropping 100.64.0.0/10", answer)
	for _, family := range []string{"-4", "-6"} {
		routes, err := sortedTableRoutes(r.ctx, n, family, tailnetTable)
		if err != nil {
			return err
		}
		rules, err := policyRules(r.ctx, n, family)
		if err != nil {
			return err
		}
		r.record(label+".ipv"+family[1:]+".table52", routes)
		r.record(label+".ipv"+family[1:]+".rules52", tableLines(rules, "lookup", tailnetTable))
	}
	output, err = inspectNetns(r.ctx, n, "ip", "-j", "addr", "show")
	if err != nil {
		return err
	}
	return routerRecordTUN(r, output, label)
}

func routerNFT(output string) (rules []string, drop string) {
	rules = []string{}
	var table, chain string
	tableRecorded, chainRecorded := false, false
	var hook string
	for _, line := range strings.Split(output, "\n") {
		normalized := strings.TrimSpace(firewall.WithoutHandles(line))
		fields := strings.Fields(normalized)
		switch {
		case len(fields) >= 4 && fields[0] == "table":
			table, chain, tableRecorded = "", "", false
			if fields[1] == "ip" || fields[1] == "ip6" {
				table = strings.Join(fields[:3], " ")
				if strings.HasPrefix(fields[2], "ts-") {
					rules = append(rules, table)
					tableRecorded = true
				}
			}
		case len(fields) >= 3 && fields[0] == "chain":
			chain, chainRecorded, hook = fields[1], false, ""
			if table != "" && strings.HasPrefix(chain, "ts-") {
				if !tableRecorded {
					rules = append(rules, table)
					tableRecorded = true
				}
				rules = append(rules, "  chain "+chain)
				chainRecorded = true
			}
		case normalized == "}":
			chain = ""
		case table != "" && chain != "" && strings.HasPrefix(normalized, "type "):
			hook = normalized
			if chainRecorded {
				rules = append(rules, "    "+hook)
			}
		case table != "" && chain != "" && normalized != "" &&
			(chainRecorded && strings.HasPrefix(chain, "ts-") || routerChainJump.MatchString(normalized)):
			if !tableRecorded {
				rules = append(rules, table)
				tableRecorded = true
			}
			if !chainRecorded {
				rules = append(rules, "  chain "+chain)
				if hook != "" {
					rules = append(rules, "    "+hook)
				}
				chainRecorded = true
			}
			rules = append(rules, "    "+firewall.ZeroCounters(normalized))
			if table == "table ip filter" && chain == "ts-input" && routerDrop.MatchString(normalized) {
				drop = strings.TrimSpace(line)
			}
		}
	}
	return rules, drop
}

func routerRecordTUN(r scenarioRun, output, label string) error {
	var links []struct {
		IfName   string
		MTU      int
		AddrInfo []struct {
			Local     string
			Prefixlen int
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(output), &links); err != nil {
		return fmt.Errorf("ip address JSON: %w", err)
	}
	for _, link := range links {
		if link.IfName != routerTUN {
			continue
		}
		addresses := make([]string, 0, len(link.AddrInfo))
		for _, addr := range link.AddrInfo {
			prefix, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", addr.Local, addr.Prefixlen))
			if err != nil {
				return err
			}
			// The kernel picks a fresh IPv6 link-local interface ID in each worker.
			if prefix.Addr().Is6() && prefix.Addr().IsLinkLocalUnicast() {
				prefix = prefix.Masked()
			}
			addresses = append(addresses, prefix.String())
		}
		slices.Sort(addresses)
		r.record(label+".tun", map[string]any{"name": link.IfName, "mtu": link.MTU, "addresses": addresses})
		return nil
	}
	r.record(label+".tun", nil)
	return nil
}

func routerDeleteDrop(r scenarioRun, n *node) error {
	output, err := inspectNetns(r.ctx, n, "nft", "-n", "-a", "list", "ruleset")
	if err != nil {
		return err
	}
	_, drop := routerNFT(output)
	if drop == "" {
		r.record("row8.delete-drop", "rule absent")
		return nil
	}
	handle := routerRuleHandle.FindStringSubmatch(drop)
	if handle == nil {
		return fmt.Errorf("no nftables handle on %q", drop)
	}
	return routerEdit(r, n, "row8.delete-drop", "nft", "delete", "rule", "ip", "filter", "ts-input", "handle", handle[1])
}

func routerAddTable54(r scenarioRun, n *node) error {
	if err := routerEdit(r, n, "row8.add-table54", "ip", "route", "add", "default", "dev", routerTUN, "table", "54"); err != nil {
		return err
	}
	routes, err := sortedTableRoutes(r.ctx, n, "-4", "54")
	if err != nil {
		return err
	}
	r.record("row8.firmware-edits.table54", routes)
	return nil
}

func routerEdit(r scenarioRun, n *node, label string, args ...string) error {
	output, err := sys.InNetns(r.ctx, n.netns(), args...).CombinedOutput()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if r.ctx.Err() != nil || !errors.As(err, &exit) {
			return fmt.Errorf("%v: %w: %s", args, err, output)
		}
		code = exit.ExitCode()
	}
	r.record(label, commandOutput{Exit: code, Output: firewall.WithoutHandles(strings.TrimSpace(string(output)))})
	return nil
}
