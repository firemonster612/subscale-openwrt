// Exercise the Go line-width gate with source that probes its column and literal rules.
package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckWidth(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       bool
	}{
		{"comment after literal", `const wide = "` + strings.Repeat("x", 165) + `" // comment`, false},
		{"Unicode comment", "// " + strings.Repeat("é", 80) + " short text", true},
		{"trailing tab", "// " + strings.Repeat("x", 156) + "\t", false},
		{"literal through end of line", `const wide = "` + strings.Repeat("x", 165) + `"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "width.go")
			if err := os.WriteFile(filename, []byte("package width\n"+tc.line+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			files := token.NewFileSet()
			file, err := parser.ParseFile(files, filename, nil, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			if got := checkWidth(files, file, filename); got != tc.want {
				t.Errorf("checkWidth = %v, want %v", got, tc.want)
			}
		})
	}
}
