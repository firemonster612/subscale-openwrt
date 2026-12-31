// Check function body length, parameter count and line width in harness Go sources.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	lineLimit  = 100
	paramLimit = 6
	// widthLimit is the widest line in columns, a tab counting as tabWidth.
	widthLimit = 160
	tabWidth   = 4
)

func main() {
	files, sources := harnessSources()
	failed := false
	for _, file := range sources {
		failed = !checkFile(files, file) || failed
	}
	if failed {
		os.Exit(1)
	}
}

func checkFile(files *token.FileSet, file *ast.File) bool {
	clean := true
	ast.Inspect(file, func(node ast.Node) bool {
		switch f := node.(type) {
		case *ast.FuncDecl:
			clean = checkFunction(files, f.Name.Name, f.Pos(), f.Type, f.Body) && clean
		case *ast.FuncLit:
			clean = checkFunction(files, "function literal", f.Pos(), f.Type, f.Body) && clean
		}
		return true
	})
	filename := files.PositionFor(file.Pos(), false).Filename
	return checkWidth(files, file, filename) && clean
}

// checkWidth reports lines wider than widthLimit. Generated files and lines whose
// excess lies inside a string literal (an embedded fixture) are exempt.
func checkWidth(files *token.FileSet, file *ast.File, filename string) bool {
	if ast.IsGenerated(file) {
		return true
	}
	src, err := os.ReadFile(filename)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fix the Go source or restore missing harness files:", err)
		return false
	}
	tokens := files.File(file.Pos())
	var literals [][2]int
	ast.Inspect(file, func(node ast.Node) bool {
		if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			start, end := tokens.Offset(lit.Pos()), tokens.Offset(lit.End())
			// go/scanner drops carriage returns from the value of a raw string.
			if src[start] == '`' {
				end = start + 2 + bytes.IndexByte(src[start+1:], '`')
			}
			literals = append(literals, [2]int{start, end})
		}
		return true
	})
	clean := true
	offset := 0
	for i, rawLine := range strings.Split(string(src), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if at, over := widthOverflow(line); over && !inLiteral(literals, offset+at, offset+len(line)) {
			fmt.Fprintf(os.Stderr, "%s:%d: line is %d columns (limit %d, tab = %d). Break it after an argument, "+
				"field, comma or operator, or name a part of it.\n", filename, i+1, columns(line), widthLimit, tabWidth)
			clean = false
		}
		offset += len(rawLine) + 1
	}
	return clean
}

func columns(line string) int {
	return utf8.RuneCountInString(line) + strings.Count(line, "\t")*(tabWidth-1)
}

// widthOverflow returns the byte offset in line of the first column past widthLimit.
func widthOverflow(line string) (int, bool) {
	column := 0
	for i, char := range line {
		column++
		if char == '\t' {
			column += tabWidth - 1
		}
		if column > widthLimit {
			return i, true
		}
	}
	return 0, false
}

func inLiteral(literals [][2]int, start, end int) bool {
	for _, span := range literals {
		if span[0] <= start && end <= span[1] {
			return true
		}
	}
	return false
}

func checkFunction(files *token.FileSet, name string, pos token.Pos, signature *ast.FuncType, body *ast.BlockStmt) bool {
	start := files.PositionFor(pos, false)
	params := signature.Params.NumFields()
	if params > paramLimit {
		fmt.Fprintf(os.Stderr, "%s: %s has %d parameters (limit %d). Pass a struct.\n", start, name, params, paramLimit)
	}
	lines := 0
	if body != nil {
		// Match clang-tidy: closing brace line minus opening brace line.
		lines = files.PositionFor(body.Rbrace, false).Line - files.PositionFor(body.Lbrace, false).Line
		if lines > lineLimit {
			fmt.Fprintf(os.Stderr, "%s: %s has %d body lines (limit %d). Split it along its steps.\n", start, name, lines, lineLimit)
		}
	}
	return lines <= lineLimit && params <= paramLimit
}
