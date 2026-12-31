package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"subscale/harness/command"
)

// make integration runs `tsharness <name>` for each name in HARNESS_CHECKS in mk/harness.mk.
// Every registered <name>check must be in it, or the check never runs in make check.
func TestRegisteredChecksRunInMakeCheck(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "make", "-s", "--no-print-directory",
		"--eval", "print-harness-checks: ; @echo $(HARNESS_CHECKS)", "print-harness-checks")
	cmd.Dir = ".."
	// An outer make's flags (OMIT=, a jobserver) must not reach this one.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		return strings.HasPrefix(v, "MAKEFLAGS=") || strings.HasPrefix(v, "MFLAGS=") || strings.HasPrefix(v, "MAKELEVEL=")
	})
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("read HARNESS_CHECKS: %v", err)
	}
	checks := strings.Fields(string(out))
	for _, name := range command.Names() {
		if strings.HasSuffix(name, "check") && !slices.Contains(checks, name) {
			t.Errorf("registered check %q is missing from HARNESS_CHECKS in mk/harness.mk; add it there", name)
		}
	}
	for _, name := range checks {
		if _, ok := command.Lookup(name); !ok {
			t.Errorf("HARNESS_CHECKS in mk/harness.mk names %q, which tsharness does not register", name)
		}
	}
}
