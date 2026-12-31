package check

import (
	"os/exec"
	"strings"
	"testing"

	"subscale/harness/sys"
)

// The portmap tests compile only into the pinned portmapper package, which the harness's
// own go vet (./...) never builds. Vet them in the overlay portmapcheck runs them in.
func TestPortmapTestsVet(t *testing.T) {
	overlay, err := writePortmapOverlay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "vet", "-mod=mod", "-modfile="+sys.HarnessModfile, "-overlay", overlay,
		"tailscale.com/net/portmapper")
	cmd.Dir = sys.HarnessDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go vet of the portmap tests: %v\n%s", err, out)
	}
}

func TestSourcePatchApply(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		patch        sourcePatch
		want         string // "" when the patch must fail
	}{
		{"once", "a b c", sourcePatch{old: "b", new: "x"}, "a x c"},
		{"missing", "a b c", sourcePatch{old: "z", new: "x"}, ""},
		{"twice", "b b", sourcePatch{old: "b", new: "x"}, ""},
		{"every occurrence", "b b", sourcePatch{old: "b", new: "x", all: true}, "x x"},
		{"every occurrence, none present", "a", sourcePatch{old: "b", new: "x", all: true}, ""},
	} {
		got, err := tc.patch.apply("file.go", tc.source)
		if tc.want == "" {
			if err == nil || !strings.Contains(err.Error(), "update the patch") {
				t.Errorf("%s: apply = %q, %v, want an error naming the fix", tc.name, got, err)
			}
		} else if err != nil || got != tc.want {
			t.Errorf("%s: apply = %q, %v, want %q", tc.name, got, err, tc.want)
		}
	}
}
