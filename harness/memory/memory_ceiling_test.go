// The C probes' own memory check must use the ceilings Usage.Check enforces.

package memory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeMemoryHeaderMatchesCeilings(t *testing.T) {
	// The header lives in test/ or one directory below it.
	paths, err := filepath.Glob("../../test/*/memory.h")
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, "../../test/support/memory.h")
	want := fmt.Sprintf("anon > %d || hwm > %d", RSSAnonCeilingKB, VMHWMCeilingKB)
	found := false
	for _, path := range paths {
		header, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		found = true
		if !strings.Contains(string(header), want) {
			t.Errorf("%s must reject memory over the harness ceilings with %q", path, want)
		}
	}
	if !found {
		t.Fatal("test/support/memory.h not found")
	}
}
