// tsharness compares observable client behavior with pinned Tailscale binaries.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	_ "subscale/harness/check" // Integration checks register their subcommands.
	"subscale/harness/command"
	_ "subscale/harness/oracle"   // Registers fuzz.
	_ "subscale/harness/scenario" // Registers list, run, diff, all and scenario checks.
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := dispatch(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func dispatch(ctx context.Context, args []string) error {
	usage := "usage: tsharness " + strings.Join(command.Names(), "|")
	if len(args) == 0 {
		return errors.New(usage)
	}
	fn, ok := command.Lookup(args[0])
	if !ok {
		return fmt.Errorf("unknown subcommand %q\n%s", args[0], usage)
	}
	return fn(ctx, args)
}
