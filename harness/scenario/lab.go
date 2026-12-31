// Hold a small network up so an agent can drive its daemons and CLIs by hand.

package scenario

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"subscale/harness/command"
)

func init() { command.Register("lab", lab) }

// lab starts control, DERP and one daemon per implementation, prints how to
// reach each node, and runs until SIGINT or SIGTERM. Nodes start logged out;
// each node's printed up command logs it in.
func lab(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	impls := fs.String("impls", "ours,ours,ref", "comma-separated ref, ours, ref-cli/ours-daemon or ours-cli/ref-daemon, one per node")
	out := fs.String("out", "", "new directory for node state, logs and rss.txt")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("lab requires -out DIR")
	}
	pairs, err := parsePairings(*impls, strings.Count(*impls, ",")+1)
	if err != nil {
		return err
	}
	def := &scenarioDef{name: "lab", nodes: len(pairs), run: idleRun(func(r scenarioRun) error { return holdLab(ctx, r) })}
	// The run outlives the signal, so cleanup stops each daemon with SIGTERM and records its memory.
	return runScenario(context.WithoutCancel(ctx), def, pairs, *out)
}

// holdLab prints each node's handles, then waits for ctx to end.
func holdLab(ctx context.Context, r scenarioRun) error {
	container, err := os.Hostname()
	if err != nil {
		return err
	}
	fmt.Printf("lab: container %s\nlab: control %s\n", container, r.t.url)
	for _, n := range r.nodes {
		cli := strings.Join(append([]string{"docker exec", container, "ip netns exec", n.netns()}, n.cliArgv()...), " ")
		fmt.Printf("%s: impl=%s netns=%s pid=%d dir=%s\n", n.hostname(), n.impl, n.netns(), n.cmd.Process.Pid, n.dir)
		fmt.Printf("%s cli: %s\n", n.hostname(), cli)
		fmt.Printf("%s up: %s %s\n", n.hostname(), cli, strings.Join(n.upArgs(r.t.url, 20*time.Second), " "))
	}
	fmt.Printf("lab: ready; stop with: docker stop -t 30 %s\n", container)
	<-ctx.Done()
	fmt.Println("lab: stopping")
	return nil
}
