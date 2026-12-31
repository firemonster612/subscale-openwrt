// Register the list, run, diff and all subcommands.

package scenario

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"subscale/harness/command"
	"subscale/harness/diff"
	"subscale/harness/sys"
)

func init() {
	command.Register("list", func(context.Context, []string) error {
		for _, s := range scenarios {
			fmt.Println(s.name)
		}
		return nil
	})
	command.Register("run", runOrDiff)
	command.Register("diff", runOrDiff)
	command.Register("all", func(ctx context.Context, args []string) error {
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		only := fs.String("scenarios", "", "comma-separated scenarios to run instead of all")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runAll(ctx, *only)
	})
}

// requireBuilt fails, naming the missing executable and how to build it, unless every
// CLI and daemon of pairs exists. A run without our daemon would test nothing.
func requireBuilt(pairs ...pairing) error {
	for _, p := range pairs {
		for _, impl := range []implementation{p.cli, p.daemon} {
			for _, name := range []string{"tailscaled", "tailscale"} {
				if _, err := sys.ImplBinary(impl.String(), name); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func runOrDiff(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	name := fs.String("scenario", "up-status", "scenario from list")
	impls := fs.String("impls", "", "comma-separated ref, ours, ref-cli/ours-daemon or ours-cli/ref-daemon, one per node")
	out := fs.String("out", "", "output directory, required for run")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	def, err := lookupScenario(*name)
	if err != nil {
		return err
	}
	if *impls == "" {
		*impls = pairingList(repeat(oursPair, def.nodes))
	}
	implementations, err := parsePairings(*impls, def.nodes)
	if err != nil {
		return err
	}
	if err := requireBuilt(implementations...); err != nil {
		return err
	}
	if args[0] == "run" {
		if *out == "" {
			return errors.New("run requires -out DIR")
		}
		if os.Getenv(scenarioWorkerEnv) == "1" {
			return runWorker(ctx, def, implementations, *out)
		}
		_, err := runIsolated(ctx, def, implementations, *out)
		return err
	}
	if err := requireBuilt(refPair); err != nil {
		return err
	}
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	fmt.Printf("artifacts: %s\n", dir)
	baseline, err := runIsolated(ctx, def, repeat(refPair, def.nodes), filepath.Join(dir, "baseline"))
	if err != nil {
		return fmt.Errorf("reference baseline: %w", err)
	}
	actual, runErr := runIsolated(ctx, def, implementations, filepath.Join(dir, "variant"))
	different := diff.Print(baseline, actual)
	if runErr != nil {
		return runErr
	}
	if different {
		return errors.New("transcripts differ")
	}
	fmt.Println("PASS: transcripts identical")
	return nil
}
