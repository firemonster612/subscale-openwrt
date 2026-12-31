// How a check reads its argument: at most one, naming a mode from the check's own closed set.

package check

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"subscale/harness/command"
)

func init() {
	command.Register("netfiltercheck", netfiltercheck)
	command.Register(netfilterCheck, netfilterTransactionCheck)
}

// modes maps each argument a check accepts to what it runs. The key "" is the run with
// no argument; a check without that key needs one.
type modes map[string]func(context.Context) error

// registerModes registers the tsharness subcommand name, which runs one of m.
func registerModes(name string, m modes) {
	command.Register(name, func(ctx context.Context, args []string) error { return m.run(ctx, "mode", args) })
}

// run runs what args[1] names, or m[""] when args holds only the subcommand. An unknown
// name or a second argument fails before anything runs, with an error that starts
// "unknown <noun>" and lists the names m accepts.
func (m modes) run(ctx context.Context, noun string, args []string) error {
	name := ""
	if len(args) > 1 {
		name = args[1]
	}
	fn, ok := m[name]
	if !ok || len(args) > 2 {
		return fmt.Errorf("unknown %s %q; expected %s", noun, args[1:], m.expected())
	}
	return fn(ctx)
}

func (m modes) expected() string {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if name != "" {
			names = append(names, name)
		}
	}
	if _, bare := m[""]; bare {
		names = append(names, "no arguments")
	}
	if len(names) > 1 {
		names[len(names)-1] = "or " + names[len(names)-1]
	}
	return strings.Join(names, ", ")
}
