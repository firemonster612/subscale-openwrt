// Interleave repeatable, bidirectional TCP trials on the scenario lab.

package scenario

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func init() {
	command.RegisterInternal("bench", bench)
	command.RegisterInternal("bench-worker", benchWorker)
}

func bench(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("set benchmark inputs on tools/dev make bench")
	}
	cpus := os.Getenv("BENCH_CPUS")
	if cpus == "" {
		var err error
		cpus, err = benchCPUList(8)
		if err != nil {
			return err
		}
	}
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	scratch, err := os.MkdirTemp(sys.RepoFile(".cache/tmp"), "bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	cmd := isolatedCommand(ctx, false, []string{"taskset", "-c", cpus}, self, "bench-worker")
	cmd.Env = append(os.Environ(), "TMPDIR="+scratch)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// benchCPUList lists available CPUs, optionally limited to the highest IDs.
func benchCPUList(limit int) (string, error) {
	var mask unix.CPUSet
	if err := unix.SchedGetaffinity(0, &mask); err != nil {
		return "", fmt.Errorf("read CPU affinity: %w", err)
	}
	count := mask.Count()
	cpus := make([]string, 0, count)
	for id := 0; len(cpus) < count; id++ {
		if mask.IsSet(id) {
			cpus = append(cpus, strconv.Itoa(id))
		}
	}
	if limit > 0 && count > limit {
		cpus = cpus[count-limit:]
	}
	return strings.Join(cpus, ","), nil
}

type benchConfig struct {
	pair pairing
	env  string
}

func (c benchConfig) String() string {
	if c.env == "" {
		return c.pair.String()
	}
	return fmt.Sprintf("%s %q", c.pair, c.env)
}

type benchSettings struct {
	configs           []benchConfig
	runs, seconds, hz int
}

func readBenchSettings(ctx context.Context) (benchSettings, error) {
	var s benchSettings
	for _, name := range strings.Fields(os.Getenv("BENCH_IMPLS")) {
		switch name {
		case "ref":
			s.configs = append(s.configs, benchConfig{pair: refPair})
		case "ours":
			assignment := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
			for _, env := range strings.Split(os.Getenv("BENCH_ENV"), ";") {
				if env != "" && !assignment.MatchString(env) {
					return s, fmt.Errorf("BENCH_ENV entry %q must be empty or NAME=value", env)
				}
				s.configs = append(s.configs, benchConfig{pair: oursPair, env: env})
			}
		default:
			return s, fmt.Errorf("BENCH_IMPLS has unknown implementation %q; use ours or ref", name)
		}
	}
	if len(s.configs) == 0 {
		return s, errors.New("BENCH_IMPLS must contain ours or ref")
	}
	for _, field := range []struct {
		name string
		dest *int
	}{{"BENCH_RUNS", &s.runs}, {"BENCH_SECONDS", &s.seconds}} {
		raw := os.Getenv(field.name)
		n, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || n <= 0 {
			return s, fmt.Errorf("%s must be a positive integer, got %q", field.name, raw)
		}
		*field.dest = int(n)
	}
	var err error
	s.hz, err = clockTicks(ctx)
	return s, err
}

type benchAttempt struct {
	benchResult
	err error
}

func (s benchSettings) rounds(ctx context.Context, dir string, raw *csv.Writer) error {
	samples := make([][2][]benchResult, len(s.configs))
	for round := 1; round <= s.runs; round++ {
		for i, config := range s.configs {
			if err := ctx.Err(); err != nil {
				return err
			}
			fmt.Printf("bench round %d/%d %s\n", round, s.runs, config)
			out := filepath.Join(dir, fmt.Sprintf("%d-%d", round, i+1))
			attempts := s.runPair(ctx, config, out)
			good := true
			for from, attempt := range attempts {
				if attempt.err != nil {
					good = false
					fmt.Fprintf(os.Stderr, "bench round %d %s %s failed: %v\n", round, config, benchDirection(from), attempt.err)
				}
				if err := raw.Write(benchRow(round, i+1, config, from, attempt)); err != nil {
					return err
				}
			}
			raw.Flush()
			if err := raw.Error(); err != nil {
				return err
			}
			if good {
				for from, attempt := range attempts {
					samples[i][from] = append(samples[i][from], attempt.benchResult)
				}
			}
		}
	}
	return printBenchTable(s.configs, samples)
}

func (s benchSettings) runPair(ctx context.Context, config benchConfig, out string) (attempts [2]benchAttempt) {
	def := &scenarioDef{
		name: "bench", nodes: len(attempts),
		setup: func(r *scenarioRun) error {
			if config.env != "" {
				r.nodeEnv = []string{config.env}
			}
			return nil
		},
		run: bodyRun(func(r scenarioRun) error {
			if err := r.waitBulkPeers(); err != nil {
				return err
			}
			addresses, err := r.ipv4s()
			if err != nil {
				return err
			}
			for from, src := range r.nodes {
				to := 1 - from
				attempts[from].benchResult, attempts[from].err = s.transfer(ctx, src, r.nodes[to], addresses[to])
			}
			return nil
		}),
	}
	err := withTranscript(out, func(out string, lines *strings.Builder) error {
		return runNodes(ctx, def, repeat(config.pair, def.nodes), out, lines, stopBenchNodes)
	})
	if err != nil {
		for i := range attempts {
			attempts[i].err = errors.Join(attempts[i].err, err)
		}
	}
	return attempts
}

// Benchmark RSS is a measurement even for configurations above the scenario ceilings.
func stopBenchNodes(nodes []*node, _ string) error {
	for _, n := range nodes {
		n.stop()
	}
	return nil
}
