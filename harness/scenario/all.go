// Schedule parallel scenario runs and rerun failures one at a time.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"subscale/harness/diff"
	"subscale/harness/sys"
)

type scenarioRunner struct {
	slots       chan struct{}
	output      sync.Mutex
	runIsolated func(context.Context, *scenarioDef, []pairing, string) (string, error)
	retries     []scenarioRetry
}

type scenarioAttempt struct {
	scenario *scenarioDef
	impls    []pairing
	out      string
	baseline *string
}

type scenarioRetry struct {
	attempt scenarioAttempt
	reason  string
}

type scenarioResult struct {
	transcript string
	err        error
	elapsed    time.Duration
	status     string
}

func scenarioJobs() (int, error) {
	jobs := max(1, runtime.NumCPU()/2)
	if value := os.Getenv("SCENARIO_JOBS"); value != "" {
		var err error
		jobs, err = strconv.Atoi(value)
		if err != nil || jobs < 1 {
			return 0, fmt.Errorf("SCENARIO_JOBS must be a positive integer, got %q", value)
		}
	}
	return jobs, nil
}

func selectedScenarios(only string) ([]*scenarioDef, error) {
	var selected []*scenarioDef
	if only == "" {
		for _, def := range scenarios {
			if !def.byName {
				selected = append(selected, def)
			}
		}
		return selected, nil
	}
	for _, name := range strings.Split(only, ",") {
		def, err := lookupScenario(name)
		if err != nil {
			return nil, err
		}
		selected = append(selected, def)
	}
	return selected, nil
}

func runAll(ctx context.Context, only string) error {
	jobs, err := scenarioJobs()
	if err != nil {
		return err
	}
	selected, err := selectedScenarios(only)
	if err != nil {
		return err
	}
	if err := requireBuilt(refPair, oursPair); err != nil {
		return err
	}
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	runner := scenarioRunner{slots: make(chan struct{}, jobs), runIsolated: runIsolated}
	return runner.runAll(ctx, selected, dir)
}

func (r *scenarioRunner) runAll(ctx context.Context, selected []*scenarioDef, dir string) error {
	fmt.Printf("artifacts: %s\nworkers: %d\nscenario  impls  result\n", dir, cap(r.slots))
	var running sync.WaitGroup
	for i, s := range selected {
		running.Go(func() {
			r.scenario(ctx, s, filepath.Join(dir, fmt.Sprintf("%02d-%s", i, s.name)))
		})
	}
	running.Wait()
	return r.rerun(ctx, dir)
}

func (r *scenarioRunner) scenario(ctx context.Context, s *scenarioDef, dir string) {
	baseline, passed := r.firstRun(ctx, scenarioAttempt{scenario: s, impls: repeat(refPair, s.nodes), out: filepath.Join(dir, "baseline")})
	if !passed {
		return
	}
	var running sync.WaitGroup
	for _, attempt := range variantAttempts(s, dir, &baseline) {
		running.Go(func() {
			r.firstRun(ctx, attempt)
		})
	}
	running.Wait()
}

func (r *scenarioRunner) firstRun(ctx context.Context, attempt scenarioAttempt) (string, bool) {
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return "", false
	}
	result := r.run(ctx, attempt)
	r.output.Lock()
	defer r.output.Unlock()
	if result.status == "PASS" {
		result.print(attempt, "PASS")
		return result.transcript, true
	}
	reason := "transcript differs"
	if result.err != nil {
		reason, _, _ = strings.Cut(result.err.Error(), "\n")
	}
	r.retries = append(r.retries, scenarioRetry{attempt, reason})
	result.print(attempt, "RETRY")
	return "", false
}

func (r *scenarioRunner) run(ctx context.Context, attempt scenarioAttempt) scenarioResult {
	r.output.Lock()
	fmt.Printf("START %s %s %s\n", attempt.scenario.name, pairingList(attempt.impls), attempt.out)
	r.output.Unlock()
	started := time.Now()
	actual, err := r.runIsolated(ctx, attempt.scenario, attempt.impls, attempt.out)
	elapsed := time.Since(started)
	status := "PASS"
	baseline := attempt.baseline
	var failure *scenarioFailure
	if err != nil && (baseline == nil || !errors.As(err, &failure)) {
		status = "ERROR"
	} else if err != nil || baseline != nil && actual != *baseline {
		status = "FAIL"
	}
	return scenarioResult{actual, err, elapsed, status}
}

func (result scenarioResult) print(attempt scenarioAttempt, status string) {
	impls := pairingList(attempt.impls)
	fmt.Printf("TIME %s %s %.3fs\n", attempt.scenario.name, impls, result.elapsed.Seconds())
	fmt.Printf("%s  %s  %s\n", attempt.scenario.name, impls, status)
}

func (result scenarioResult) printFailure(attempt scenarioAttempt) {
	result.print(attempt, result.status)
	if attempt.baseline != nil {
		diff.Print(*attempt.baseline, result.transcript)
	}
	if result.err != nil {
		fmt.Println(result.err)
	}
	fmt.Printf("worker log: %s\n", filepath.Join(attempt.out, "worker.log"))
}

func (r *scenarioRunner) rerun(ctx context.Context, dir string) error {
	const maxFlaky = 3
	var flaky []string
	failed := false
	for _, retry := range r.retries {
		if ctx.Err() != nil {
			break
		}
		attempt := retry.attempt
		attempt.out += "-rerun"
		result := r.run(ctx, attempt)
		if result.status != "PASS" {
			result.printFailure(attempt)
			fmt.Printf("first run worker log: %s\n", filepath.Join(retry.attempt.out, "worker.log"))
			failed = true
			continue
		}
		result.print(attempt, "FLAKY")
		line := fmt.Sprintf("FLAKY  %s  %s  first run: %s\n", attempt.scenario.name, pairingList(attempt.impls), retry.reason)
		fmt.Print(line)
		flaky = append(flaky, line)
		if attempt.baseline == nil && r.runDeferredVariants(ctx, attempt, result.transcript) {
			failed = true
		}
	}
	flakyPath := filepath.Join(dir, "flaky.txt")
	if len(flaky) > 0 {
		if err := os.WriteFile(flakyPath, []byte(strings.Join(flaky, "")), 0644); err != nil {
			return fmt.Errorf("write flaky results: %w", err)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(flaky) > maxFlaky {
		return fmt.Errorf("too many flaky variants (%d)", len(flaky))
	}
	if failed {
		return errors.New("one or more variants did not pass")
	}
	if len(flaky) > 0 {
		fmt.Printf("all variants passed; %d flaky, listed in %s\n", len(flaky), flakyPath)
	} else {
		fmt.Println("all variants passed")
	}
	return nil
}

func (r *scenarioRunner) runDeferredVariants(ctx context.Context, baseline scenarioAttempt, transcript string) bool {
	failed := false
	for _, attempt := range variantAttempts(baseline.scenario, filepath.Dir(baseline.out), &transcript) {
		if ctx.Err() != nil {
			break
		}
		attempt.out += "-rerun"
		result := r.run(ctx, attempt)
		if result.status != "PASS" {
			result.printFailure(attempt)
			failed = true
		} else {
			result.print(attempt, "PASS")
		}
	}
	return failed
}

func variantAttempts(s *scenarioDef, dir string, baseline *string) []scenarioAttempt {
	var attempts []scenarioAttempt
	for i, impls := range scenarioVariants(s) {
		out := filepath.Join(dir, fmt.Sprintf("variant-%02d", i))
		attempts = append(attempts, scenarioAttempt{s, impls, out, baseline})
	}
	return attempts
}

// scenarioVariants lists the pairings `all` compares with def's reference baseline.
func scenarioVariants(def *scenarioDef) [][]pairing {
	variants := matrixVariants(def)
	if def.cross == crossNone {
		return variants
	}
	for _, cross := range crossPairs {
		switch def.cross {
		case crossNode0:
			v := repeat(refPair, def.nodes)
			v[0] = cross
			variants = append(variants, v)
		case crossEvery:
			variants = append(variants, repeat(cross, def.nodes))
		}
	}
	return variants
}

func matrixVariants(def *scenarioDef) [][]pairing {
	var variants [][]pairing
	switch def.matrix {
	case matrixSubsets:
		for mask := 1; mask < 1<<def.nodes; mask++ {
			v := repeat(refPair, def.nodes)
			for i := range v {
				if mask&(1<<i) != 0 {
					v[i] = oursPair
				}
			}
			variants = append(variants, v)
		}
	case matrixPairings:
		for _, a := range allPairs {
			for _, b := range allPairs {
				if a != refPair || b != refPair {
					variants = append(variants, []pairing{a, b})
				}
			}
		}
	case matrixSingles:
		for i := 0; i < def.nodes; i++ {
			v := repeat(refPair, def.nodes)
			v[i] = oursPair
			variants = append(variants, v)
		}
		if def.nodes > 1 {
			variants = append(variants, repeat(oursPair, def.nodes))
		} else {
			for _, cross := range crossPairs {
				variants = append(variants, []pairing{cross})
			}
		}
	}
	return variants
}
