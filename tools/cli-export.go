// Export pinned ffcli metadata for tools/cli-docs.py through a source overlay.
// Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause
package cli

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"unicode"
)

// ExportCLI includes the commands and flags intentionally hidden from JSON docs.
func ExportCLI() {
	type flagDoc struct {
		Name, Usage, Default, Placeholder, Help, Type string
		Bool                                          bool
	}
	type commandDoc struct {
		Path, Short, Long, Usage string
		Exec, Defaults           bool
		Flags                    []flagDoc
		FlagSetName              string `json:",omitempty"`
	}
	var commands []commandDoc
	walkCommands(newRootCmd(), func(w cmdWalk) bool {
		c := commandDoc{Path: w.Path(), Short: w.ShortHelp, Long: w.LongHelp,
			Usage: w.ShortUsage, Exec: w.Exec != nil}
		if w.FlagSet == nil {
			w.FlagSet = flag.NewFlagSet(w.Name, flag.ContinueOnError)
		}
		if w.FlagSet.Name() != w.Name {
			c.FlagSetName = w.FlagSet.Name()
		}
		c.Defaults = w.UsageFunc(w.Command) != usageFuncNoDefaultValues(w.Command)
		w.FlagSet.VisitAll(func(f *flag.Flag) {
			v := f.Value
			if once, ok := v.(*onceFlagValue); ok {
				v = once.Value
			}
			typ := fmt.Sprintf("%T", v)
			if g, ok := v.(flag.Getter); ok {
				typ = fmt.Sprintf("%T", g.Get())
			}
			name, help := flag.UnquoteUsage(f)
			c.Flags = append(c.Flags, flagDoc{f.Name, f.Usage, f.DefValue, name, help, typ, isBoolFlag(f)})
		})
		commands = append(commands, c)
		return true
	})
	doc := struct {
		Commands    []commandDoc
		AppCapRunes []byte
	}{Commands: commands}
	if os.Getenv("SUBSCALE_CLI_APP_CAP_RUNES") == "1" {
		doc.AppCapRunes = appCapRunes()
	}
	if err := json.NewEncoder(os.Stdout).Encode(doc); err != nil {
		panic(err)
	}
}

// The non-ASCII `\pL\pN` ranges used by the Serve capability flag, stored
// as pairs of varints for the gap and length of each range.
func appCapRunes() []byte {
	accept := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }
	var ranges []byte
	next := rune(128)
	for r := next; r <= unicode.MaxRune; r++ {
		if !accept(r) {
			continue
		}
		first := r
		for r < unicode.MaxRune && accept(r+1) {
			r++
		}
		ranges = binary.AppendUvarint(ranges, uint64(first-next))
		ranges = binary.AppendUvarint(ranges, uint64(r-first))
		next = r + 1
	}
	return ranges
}
