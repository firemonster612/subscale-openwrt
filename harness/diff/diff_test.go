package diff_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"subscale/harness/diff"
)

func printDiff(t *testing.T, baseline, variant string) (bool, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "diff.txt")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = stdout }()
	changed := diff.Print(baseline, variant)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return changed, string(output)
}

func TestPrintIdentical(t *testing.T) {
	if changed, output := printDiff(t, "a\nb\n", "a\nb\n"); changed || output != "" {
		t.Fatalf("identical transcripts: changed=%v, output=%q", changed, output)
	}
}

func TestPrintChanges(t *testing.T) {
	var lines []string
	for i := 1; i <= 300; i++ {
		lines = append(lines, fmt.Sprintf("line %d\n", i))
	}
	baseline := strings.Join(lines, "")
	const headers = "--- baseline/transcript.txt\n+++ variant/transcript.txt\n"
	for _, tc := range []struct{ name, baseline, variant, hunk string }{
		{"middle", baseline, strings.Replace(baseline, "line 150\n", "changed\n", 1),
			"@@ -147,7 +147,7 @@\n line 147\n line 148\n line 149\n-line 150\n+changed\n line 151\n line 152\n line 153\n"},
		{"added tail", "a\nb\nc\nd\n", "a\nb\nc\nd\ne\n", "@@ -2,3 +2,4 @@\n b\n c\n d\n+e\n"},
		{"removed head", "a\nb\nc\nd\ne\n", "b\nc\nd\ne\n", "@@ -1,4 +1,3 @@\n-a\n b\n c\n d\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, output := printDiff(t, tc.baseline, tc.variant)
			if !changed || output != headers+tc.hunk {
				t.Fatalf("changed=%v, output=\n%s", changed, output)
			}
		})
	}
}
