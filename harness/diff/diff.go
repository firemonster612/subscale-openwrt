// Package diff prints how a variant transcript differs from its baseline.
package diff

import (
	"fmt"
	"strings"
)

// Print writes a unified line diff and reports whether the transcripts differ.
func Print(want, got string) bool {
	if want == got {
		return false
	}
	fmt.Print("--- baseline/transcript.txt\n+++ variant/transcript.txt\n")
	a := splitLines(want)
	b := splitLines(got)
	printHunks(lineEdits(a, b))
	return true
}

func splitLines(s string) []string {
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

type lineEdit struct {
	prefix byte
	line   string
}

// lineEdits keeps a longest common subsequence. Prefer deletions before
// insertions when either choice would keep the same number of lines.
func lineEdits(a, b []string) []lineEdit {
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = 1 + lcs[i+1][j+1]
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	edits := make([]lineEdit, 0, len(a)+len(b)-lcs[0][0])
	for i, j := 0, 0; i < len(a) || j < len(b); {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			edits = append(edits, lineEdit{' ', a[i]})
			i++
			j++
		case i < len(a) && (j == len(b) || lcs[i+1][j] >= lcs[i][j+1]):
			edits = append(edits, lineEdit{'-', a[i]})
			i++
		default:
			edits = append(edits, lineEdit{'+', b[j]})
			j++
		}
	}
	return edits
}

func printHunks(edits []lineEdit) {
	const context = 3
	var a, b int
	for pos := 0; pos < len(edits); {
		change := pos
		for change < len(edits) && edits[change].prefix == ' ' {
			change++
		}
		if change == len(edits) {
			break
		}
		start := max(pos, change-context)
		a += start - pos
		b += start - pos

		last := change
		for i := change + 1; i < len(edits) && i-last <= 2*context+1; i++ {
			if edits[i].prefix != ' ' {
				last = i
			}
		}
		pos = min(last+context+1, len(edits))
		aCount, bCount := printHunk(edits[start:pos], a, b)
		a += aCount
		b += bCount
	}
}

// a and b count lines before the hunk. Unified diffs start empty ranges at
// that count and nonempty ranges at the following line.
func printHunk(edits []lineEdit, a, b int) (aCount, bCount int) {
	for _, edit := range edits {
		if edit.prefix != '+' {
			aCount++
		}
		if edit.prefix != '-' {
			bCount++
		}
	}
	if aCount > 0 {
		a++
	}
	if bCount > 0 {
		b++
	}
	fmt.Printf("@@ -%d,%d +%d,%d @@\n", a, aCount, b, bCount)
	for _, edit := range edits {
		fmt.Printf("%c%s", edit.prefix, edit.line)
		if !strings.HasSuffix(edit.line, "\n") {
			fmt.Print("\n\\ No newline at end of file\n")
		}
	}
	return aCount, bCount
}
