package sys

import (
	"os"
	"path/filepath"
	"testing"
)

// The omit-tags stamp (OMIT_STAMP in mk/build.mk) lists the omitted tags, then the files they leave out.
func TestDaemonOmitsReadsOurStamp(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "subscaled")
	if err := os.WriteFile(binary, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OURS_BIN", binary)
	for _, test := range []struct {
		stamp   string
		feature string
		want    bool
	}{
		{"", "logtail", false},
		{"ssh logtail src/logtail/logtail.c", "logtail", true},
		{"ssh netlog src/logtail/logtail.c", "logtail", false},
	} {
		if test.stamp != "" {
			if err := os.WriteFile(filepath.Join(dir, "omit-tags"), []byte(test.stamp+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := DaemonOmits("ours", test.feature); err != nil || got != test.want {
			t.Errorf("stamp %q: DaemonOmits(ours, %s) = %v, %v, want %v", test.stamp, test.feature, got, err, test.want)
		}
	}
}
