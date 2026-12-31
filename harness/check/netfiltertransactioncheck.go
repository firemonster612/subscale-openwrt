// Check that failed firewall operations leave the same rules as the reference, and that
// the firewall runner copes with a hostile environment. `netfiltertransactioncheck` runs
// every case; `netfiltertransactioncheck <case>` runs one.

package check

import (
	"context"
	"fmt"
	"os"
	"strings"

	"subscale/harness/command"
	"subscale/harness/sys"
)

const netfilterCheck = "netfiltertransactioncheck"

func init() {
	command.RegisterInternal(nftOwnerCommand, ownNftMangle)
	command.RegisterInternal(nftReferenceCommand, referenceNftTransaction)
}

// firewallCase is one case of the check: a probe of our firewall code in its own
// namespace, or an nftables transaction compared with the reference's.
type firewallCase struct {
	name string
	run  func(context.Context) error
}

func firewallCases() []firewallCase {
	cases := []firewallCase{
		{"iptables-warnings", checkIptablesWarnings},
		{"referenced-chain", checkReferencedChains},
		{"partial-connmark", checkPartialConnmark},
		{"port-retry", checkPortRetry},
		{"ipv6-nat-fallback", checkIPv6NATFallback},
		{"src-valid-mark", checkSrcValidMark},
		{"forced-iptables-startup", checkForcedIptablesStartup},
		{"command-timeout", checkFirewallCommandTimeout},
	}
	for _, c := range nftCases {
		cases = append(cases, firewallCase{c.name, func(ctx context.Context) error { return compareNftTransaction(ctx, c) }})
	}
	return cases
}

// netfilterTransactionCheck runs every case in order, or the one its argument names.
func netfilterTransactionCheck(ctx context.Context, args []string) error {
	cases := firewallCases()
	byName := modes{"": func(ctx context.Context) error {
		for _, c := range cases {
			if err := c.run(ctx); err != nil {
				return err
			}
		}
		return nil
	}}
	for _, c := range cases {
		byName[c.name] = c.run
	}
	return byName.run(ctx, "case", args)
}

// inScratchNetns runs fn in a new network namespace named for this process and
// purpose, and removes the namespace afterwards.
func inScratchNetns(ctx context.Context, purpose string, fn func(ns string) error) error {
	ns := fmt.Sprintf("tsft-%d-%s", os.Getpid(), purpose)
	remove, err := sys.AddNetns(ctx, ns)
	if err != nil {
		return err
	}
	defer remove()
	return fn(ns)
}

// loadNftRules loads rules, an nft script, into namespace ns.
func loadNftRules(ctx context.Context, ns, rules string) error {
	cmd := sys.InNetns(ctx, ns, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft fixture %q: %w: %s", rules, err, out)
	}
	return nil
}
