// Package command is the registry of tsharness subcommands. Each package that
// owns a subcommand registers it in init, so adding one never edits main.
package command

import (
	"context"
	"fmt"
	"slices"
)

// Func runs a subcommand. args[0] is the subcommand's own name.
type Func func(ctx context.Context, args []string) error

type subcommand struct {
	run      Func
	internal bool
}

var commands = map[string]subcommand{}

// Register adds a subcommand. Registering one name twice is a programming error.
func Register(name string, fn Func) {
	register(name, subcommand{run: fn})
}

// RegisterInternal adds a worker command that remains callable without appearing in usage.
func RegisterInternal(name string, fn Func) {
	register(name, subcommand{run: fn, internal: true})
}

func register(name string, cmd subcommand) {
	if _, dup := commands[name]; dup {
		panic(fmt.Sprintf("tsharness subcommand %q registered twice", name))
	}
	commands[name] = cmd
}

// Names returns the public subcommands, sorted.
func Names() []string {
	names := make([]string, 0, len(commands))
	for name, cmd := range commands {
		if !cmd.internal {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Lookup returns the subcommand registered as name.
func Lookup(name string) (Func, bool) {
	cmd, ok := commands[name]
	return cmd.run, ok
}
