// Check the implementation matrix and the scheduling and reporting of scenario runs.

package scenario

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestScenarioVariantCoverage(t *testing.T) {
	for _, test := range []struct {
		name  string
		count int
	}{
		{"fresh", 3},
		{"ping2", 3},
		{"exit-node", 9},
		{"router-contract", 9},
		{"exit-node-dns", 7},
		{"peer-relay", 9},
		{"taildrop", 15},
		{"us-taildrop", 15},
		{"dns-cli", 15},
		{"profiles", 15},
		{"ssh_accept", 15},
		{"us-ssh", 15},
		{"netmon", 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			def, err := lookupScenario(test.name)
			if err != nil {
				t.Fatal(err)
			}
			variants := scenarioVariants(def)
			if len(variants) != test.count {
				t.Fatalf("got %d variants, want %d", len(variants), test.count)
			}
			seen := make(map[string]bool)
			for _, variant := range variants {
				if len(variant) != def.nodes {
					t.Fatalf("variant %v has %d pairings, want %d", variant, len(variant), def.nodes)
				}
				label := pairingList(variant)
				if seen[label] || label == pairingList(repeat(refPair, def.nodes)) {
					t.Fatalf("duplicate run: %s", label)
				}
				seen[label] = true
			}
		})
	}
}

func TestScenarioRetryPass(t *testing.T) {
	worker := func(_ context.Context, _ *scenarioDef, impls []pairing, out string) (string, error) {
		switch filepath.Base(out) {
		case "variant-00":
			return "", errors.New("timed out\nworker detail")
		case "variant-00-rerun":
			if pairingList(impls) != "ours" {
				t.Errorf("rerun implementations = %v, want [ours]", impls)
			}
		default:
			if strings.HasSuffix(out, "-rerun") {
				t.Errorf("passing run was retried: %s", out)
			}
		}
		return "transcript\n", nil
	}
	dir, output, err := runScenarioSuiteForTest(t, worker, &scenarioDef{name: "fresh", nodes: 1})
	if err != nil {
		t.Fatalf("runAll: %v\n%s", err, output)
	}
	path := filepath.Join(dir, "flaky.txt")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const flaky = "FLAKY  fresh  ours  first run: timed out\n"
	if string(contents) != flaky || !strings.Contains(output, flaky) || !strings.Contains(output, "fresh  ours  RETRY\n") ||
		strings.Contains(output, "  ERROR\n") {
		t.Fatalf("flaky.txt = %q, output:\n%s", contents, output)
	}
	if !strings.HasSuffix(output, "all variants passed; 1 flaky, listed in "+path+"\n") {
		t.Fatalf("missing success summary:\n%s", output)
	}
}

func TestScenarioRetryFailure(t *testing.T) {
	for _, test := range []struct {
		status string
		err    error
	}{{"FAIL", fail("scenario assertion")}, {"ERROR", errors.New("worker error")}} {
		t.Run(test.status, func(t *testing.T) {
			worker := func(_ context.Context, _ *scenarioDef, _ []pairing, out string) (string, error) {
				switch filepath.Base(out) {
				case "variant-00":
					return "first transcript\n", nil
				case "variant-00-rerun":
					return "rerun transcript\n", test.err
				}
				return "baseline transcript\n", nil
			}
			dir, output, err := runScenarioSuiteForTest(t, worker, &scenarioDef{name: "fresh", nodes: 1})
			if err == nil || err.Error() != "one or more variants did not pass" {
				t.Fatalf("runAll = %v, want a final variant failure", err)
			}
			for _, want := range []string{
				"fresh  ours  RETRY\n",
				"fresh  ours  " + test.status + "\n",
				"-baseline transcript\n+rerun transcript\n",
				"worker log: " + filepath.Join(dir, "00-fresh/variant-00-rerun/worker.log") + "\n",
				"first run worker log: " + filepath.Join(dir, "00-fresh/variant-00/worker.log") + "\n",
			} {
				if !strings.Contains(output, want) {
					t.Errorf("missing %q in:\n%s", want, output)
				}
			}
			if strings.Contains(output, "+first transcript\n") || strings.Contains(output, "FLAKY  ") {
				t.Fatalf("unexpected first-run diff or flaky result:\n%s", output)
			}
		})
	}
}

func TestScenarioRetryBaseline(t *testing.T) {
	worker := func(_ context.Context, _ *scenarioDef, _ []pairing, out string) (string, error) {
		switch filepath.Base(out) {
		case "baseline":
			return "incomplete baseline\n", errors.New("reference timed out")
		case "variant-00-rerun":
			return "different variant\n", nil
		}
		return "recovered baseline\n", nil
	}
	_, output, err := runScenarioSuiteForTest(t, worker, &scenarioDef{name: "fresh", nodes: 1})
	if err == nil {
		t.Fatal("runAll accepted a variant that differs from the recovered baseline")
	}
	for _, want := range []string{
		"fresh  ref  RETRY\n",
		"FLAKY  fresh  ref  first run: reference timed out\n",
		"fresh  ours  FAIL\n",
		"-recovered baseline\n+different variant\n",
		"fresh  ref-cli/ours-daemon  PASS\n",
		"fresh  ours-cli/ref-daemon  PASS\n",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in:\n%s", want, output)
		}
	}
	baselineEnd := strings.Index(output, "fresh  ref  FLAKY\n")
	variantStart := strings.Index(output, "START fresh ours ")
	if baselineEnd < 0 || variantStart < baselineEnd || strings.Count(output, "START fresh ") != 5 {
		t.Fatalf("expected two baselines, then three variants:\n%s", output)
	}
}

func TestScenarioRetryLimitAndScheduling(t *testing.T) {
	for _, test := range []struct {
		name string
		want int
	}{{"within limit", 3}, {"over limit", 4}} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var firstPassDone, rerunsActive atomic.Int32
				worker := func(_ context.Context, def *scenarioDef, _ []pairing, out string) (string, error) {
					if strings.HasSuffix(out, "-rerun") {
						active := rerunsActive.Add(1)
						defer rerunsActive.Add(-1)
						if firstPassDone.Load() != 8 || active != 1 {
							t.Errorf("rerun %s overlapped another worker", out)
						}
						// Advance the fake clock while this rerun holds its worker slot.
						time.Sleep(time.Second)
						return "baseline\n", nil
					}
					defer firstPassDone.Add(1)
					switch filepath.Base(out) {
					case "variant-00":
						return "different transcript\n", nil
					case "variant-01":
						if def.name == "fresh" || test.want == 4 {
							return "different transcript\n", nil
						}
					}
					// Advance the fake clock while this first attempt holds its worker slot.
					time.Sleep(time.Second)
					return "baseline\n", nil
				}
				_, output, err := runScenarioSuiteForTest(t, worker, &scenarioDef{name: "fresh", nodes: 1}, &scenarioDef{name: "localapi-head", nodes: 1})
				if test.want == 3 && err != nil || test.want == 4 && (err == nil || err.Error() != "too many flaky variants (4)") {
					t.Fatalf("unexpected result for %d flaky variants: %v", test.want, err)
				}
				if count := strings.Count(output, "first run: transcript differs\n"); count != test.want {
					t.Fatalf("got %d flaky variants, want %d:\n%s", count, test.want, output)
				}
			})
		})
	}
}

func runScenarioSuiteForTest(
	t *testing.T,
	worker func(context.Context, *scenarioDef, []pairing, string) (string, error),
	selected ...*scenarioDef,
) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	file, err := os.Create(filepath.Join(dir, "output"))
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = stdout }()
	runner := scenarioRunner{slots: make(chan struct{}, 4), runIsolated: worker}
	runErr := runner.runAll(t.Context(), selected, dir)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return dir, string(contents), runErr
}

func TestScenarioJobs(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int
	}{{"1", 1}, {"4", 4}, {"0", 0}, {"-1", 0}, {"invalid", 0}} {
		t.Run(test.value, func(t *testing.T) {
			t.Setenv("SCENARIO_JOBS", test.value)
			jobs, err := scenarioJobs()
			if test.want > 0 {
				if err != nil || jobs != test.want {
					t.Fatalf("jobs=%d: %v", jobs, err)
				}
			} else if err == nil {
				t.Fatal("invalid worker count accepted")
			}
		})
	}
}

func TestRegistryDefinitionsAreValid(t *testing.T) {
	if len(scenarios) == 0 {
		t.Fatal("no scenario registered")
	}
	for _, def := range scenarios {
		if err := def.check(); err != nil {
			t.Error(err)
		}
		for _, i := range def.userspace {
			if i < 0 || i >= def.nodes {
				t.Errorf("%s: userspace node %d out of range", def.name, i)
			}
		}
		for _, pair := range def.blocked {
			if pair[0] >= def.nodes || pair[1] >= def.nodes {
				t.Errorf("%s: blocked pair %v out of range", def.name, pair)
			}
		}
	}
}

func TestPairingMatrixRequiresTwoNodes(t *testing.T) {
	def := scenarioDef{name: "pairings", nodes: 3, matrix: matrixPairings, run: bodyRun(func(scenarioRun) error { return nil })}
	if err := def.check(); err == nil || !strings.Contains(err.Error(), "Set nodes to 2 or use matrixSingles or matrixSubsets") {
		t.Fatalf("wrong-node-count matrix: %v", err)
	}
	def.nodes = 2
	if err := def.check(); err != nil {
		t.Fatalf("two-node pairings: %v", err)
	}
}
