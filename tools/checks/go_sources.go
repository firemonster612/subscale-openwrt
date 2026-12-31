// Parse the Go files under harness/ for the AST checks.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
)

func harnessSources() (*token.FileSet, []*ast.File) {
	files := token.NewFileSet()
	var sources []*ast.File
	err := filepath.WalkDir("harness", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" {
			return err
		}
		file, err := parser.ParseFile(files, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		sources = append(sources, file)
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fix the Go source or restore missing harness files:", err)
		os.Exit(1)
	}
	return files, sources
}
