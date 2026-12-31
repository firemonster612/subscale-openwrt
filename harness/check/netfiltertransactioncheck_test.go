package check

import (
	"io"
	"strings"
	"testing"

	"tailscale.com/types/preftype"
)

func TestFirewallCaseSelection(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range firewallCases() {
		if seen[c.name] || c.run == nil {
			t.Errorf("case %q is repeated or has no run", c.name)
		}
		seen[c.name] = true
	}
	for _, c := range nftCases {
		if c.reference == nil {
			t.Errorf("nftables case %q has no reference side", c.name)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{netfilterCheck, "bogus"}, "unknown case"},
		{[]string{netfilterCheck, "modes", "extra"}, "unknown case"},
	} {
		if err := netfilterTransactionCheck(t.Context(), tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want an error containing %q", tc.args, err, tc.want)
		}
	}
	if err := referenceNftTransaction(t.Context(), []string{nftReferenceCommand, "bogus"}); err == nil {
		t.Error("the reference side ran an unknown case")
	}
}

func TestModeStepEncoding(t *testing.T) {
	for _, mode := range []preftype.NetfilterMode{preftype.NetfilterOff, preftype.NetfilterNoDivert, preftype.NetfilterOn} {
		if got := parseModeByte(setMode(mode).byte()); got != mode {
			t.Errorf("mode %v crosses the pipe as %v", mode, got)
		}
	}
	// The bytes netfiltertransactioncheck.c reads: '1' is NoDivert, 'p' and 'q' are the two ports.
	script := modesInput(modesPort10000, modesSet(preftype.NetfilterNoDivert), modesPort10001, modesSet(preftype.NetfilterOff))
	if b, err := io.ReadAll(script); err != nil || string(b) != "p1q0" {
		t.Errorf("modes script = %q, %v, want p1q0", b, err)
	}
}
