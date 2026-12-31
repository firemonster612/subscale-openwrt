// Check that our daemon picks the same firewall runner (iptables or nftables) as the
// reference in fresh namespaces. `netfiltercheck` runs every case;
// `netfiltercheck -reference HINT` is the reference side of one probe.

package check

import (
	"context"
	"fmt"
	"os"
	"strings"

	"tailscale.com/types/logger"
	"tailscale.com/util/linuxfw"

	"subscale/harness/sys"
)

// runnerCase is one firewall environment both implementations detect a runner in.
type runnerCase struct {
	name string
	hint string // the firewall mode hint passed to the detector
	env  string // TS_DEBUG_FIREWALL_MODE
	// rules is an nft script loaded into the namespace before the probe.
	rules string
	// absent leaves neither tool on the PATH.
	absent bool
}

var runnerCases = []runnerCase{
	{name: "default"}, {name: "auto", hint: "auto"},
	{name: "fw4", hint: "auto", rules: "table inet fw4 { chain input { type filter hook input priority filter; counter accept; }; }"},
	{name: "forced-ipt", hint: "nftables", env: "iptables"},
	{name: "forced-nft", hint: "iptables", env: "nftables"},
	{name: "unknown", hint: "unknown"}, {name: "nft-only", absent: true},
}

func netfiltercheck(ctx context.Context, args []string) error {
	if len(args) == 3 && args[1] == "-reference" {
		return referenceRunner(args[2])
	}
	if len(args) != 1 {
		return fmt.Errorf("unknown mode %q; expected -reference HINT or no arguments", args[1:])
	}
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	for _, c := range runnerCases {
		var results [2]string
		for i, argv := range [][]string{
			{self, "netfiltercheck", "-reference", c.hint},
			{sys.NativeBinary("netfiltercheck"), c.hint},
		} {
			// Every probe runs in a fresh namespace so dummy tables and rule counts
			// are observed independently, including fw4's inet table with both tools.
			err := inScratchNetns(ctx, fmt.Sprintf("runner-%d", i), func(ns string) error {
				var err error
				results[i], err = c.probe(ctx, ns, dir, argv)
				return err
			})
			if err != nil {
				return fmt.Errorf("%s probe %d: %w", c.name, i, err)
			}
		}
		if results[0] != results[1] {
			return fmt.Errorf("%s: ref %q ours %q", c.name, results[0], results[1])
		}
		fmt.Printf("PASS netfilter detection %s: %s", c.name, results[0])
	}
	return nil
}

// probe runs one detector, argv, in namespace ns and returns what it printed. empty is
// a directory with neither firewall tool, for the case where both are absent.
func (c runnerCase) probe(ctx context.Context, ns, empty string, argv []string) (string, error) {
	if c.rules != "" {
		if err := loadNftRules(ctx, ns, c.rules); err != nil {
			return "", err
		}
	}
	cmd := sys.InNetns(ctx, ns, argv...)
	cmd.Env = append(os.Environ(), "TS_DEBUG_FIREWALL_MODE="+c.env)
	if c.absent {
		cmd.Env = append(cmd.Env, "PATH="+empty)
	}
	output, err := cmd.Output()
	return string(output), err
}

// referenceRunner prints which runner the reference's linuxfw picks for hint.
func referenceRunner(hint string) error {
	runner, err := linuxfw.New(logger.Discard, hint)
	if err != nil {
		return err
	}
	kind := "iptables"
	if strings.Contains(fmt.Sprintf("%T", runner), "nftables") {
		kind = "nftables"
	}
	fmt.Println(kind)
	return nil
}
