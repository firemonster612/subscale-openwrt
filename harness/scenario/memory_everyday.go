// Run fresh everyday memory samples and compare their medians with the budget.

package scenario

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"subscale/harness/command"
	"subscale/harness/memory"
	"subscale/harness/sys"
)

const everydayRuns = 3

func init() { command.Register(everydayName, memoryEveryday) }

func memoryEveryday(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	record := flags.Bool("record", false, "write the measured medians to the budget file")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("usage: tsharness %s [--record]", everydayName)
	}
	binary, err := sys.ImplBinary("ours", "tailscaled")
	if err != nil {
		return err
	}
	profile, err := memory.DaemonProfile(binary)
	if err != nil {
		return err
	}
	path, budgetFields := everydayBudget(profile)
	var budgets map[string]int64
	if !*record {
		budgets, err = readEverydayBudgets(path, budgetFields)
		if err != nil {
			return err
		}
	}
	samples, err := measureEveryday(ctx)
	if err != nil {
		return err
	}
	return reportEveryday(path, budgetFields, budgets, samples)
}

// The max tier gates RssAnon in memory-everyday.txt; the others gate VmRSS too, in
// memory-everyday-<tier>.txt.
func everydayBudget(profile memory.Profile) (string, []string) {
	if profile == memory.MaxProfile {
		return sys.RepoFile("tools/checks/memory-everyday.txt"), everydayFields[:1]
	}
	return sys.RepoFile("tools/checks/memory-everyday-" + string(profile) + ".txt"), everydayFields[:]
}

func measureEveryday(ctx context.Context) (samples [everydayRuns]everydaySamples, err error) {
	def, err := lookupScenario(everydayName)
	if err != nil {
		return samples, err
	}
	pairs := repeat(oursPair, def.nodes)
	dir, err := sys.ResultDir()
	if err != nil {
		return samples, err
	}
	fmt.Printf("artifacts: %s\n", dir)
	for i := range samples {
		out := filepath.Join(dir, fmt.Sprintf("sample-%d", i+1))
		if _, err := runIsolated(ctx, def, pairs, out); err != nil {
			return samples, fmt.Errorf("%s sample %d: %w", everydayName, i+1, err)
		}
		data, err := os.ReadFile(filepath.Join(out, everydayName+".json"))
		if err != nil {
			return samples, err
		}
		if err := json.Unmarshal(data, &samples[i]); err != nil {
			return samples, err
		}
	}
	return samples, nil
}

var everydayFields = [...]string{"RssAnon", "VmRSS"}

func readEverydayBudgets(path string, budgetFields []string) (map[string]int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	budgets := make(map[string]int64)
	for i, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) == 2 {
			name := fields[0]
			state, field, _ := strings.Cut(name, ".")
			value, err := strconv.ParseInt(fields[1], 10, 32)
			_, duplicate := budgets[name]
			if err == nil && value >= 0 && !duplicate && slices.Contains(everydayStates[:], state) && slices.Contains(budgetFields, field) {
				budgets[name] = value
				continue
			}
		}
		return nil, fmt.Errorf("%s:%d: invalid budget row %q", path, i+1, line)
	}
	for _, state := range everydayStates {
		for _, field := range budgetFields {
			name := state + "." + field
			if _, ok := budgets[name]; !ok {
				return nil, fmt.Errorf("%s: missing budget for %s", path, name)
			}
		}
	}
	return budgets, nil
}

func reportEveryday(path string, budgetFields []string, budgets map[string]int64, samples [everydayRuns]everydaySamples) error {
	var recorded strings.Builder
	fmt.Fprintln(&recorded, "# Median of three fresh x86_64-musl runs, in kB.")
	fmt.Printf("%-21s %-8s %11s %13s %11s   %s\n", "STATE", "FIELD", "BUDGET kB", "MEASURED kB", "DIFF kB", "SAMPLES kB")
	var exceeded []string
	for i, state := range everydayStates {
		for j, field := range everydayFields {
			var values [everydayRuns]int64
			for run := range values {
				sample := samples[run][i]
				values[run] = [...]int64{sample.Anon, sample.Total}[j]
			}
			slices.Sort(values[:])
			median := values[everydayRuns/2]
			if !slices.Contains(budgetFields, field) {
				fmt.Printf("%-21s %-8s %11s %13d %11s   %v\n", state, field, "-", median, "-", values)
				continue
			}
			name := state + "." + field
			budget := budgets[name]
			if budgets == nil {
				budget = median
				fmt.Fprintf(&recorded, "%s %d\n", name, median)
			}
			fmt.Printf("%-21s %-8s %11d %13d %+11d   %v\n", state, field, budget, median, median-budget, values)
			if median*100 > budget*105 {
				exceeded = append(exceeded, name)
			}
		}
	}
	if budgets == nil {
		return os.WriteFile(path, []byte(recorded.String()), 0o644)
	}
	if len(exceeded) != 0 {
		return fmt.Errorf("%s exceeded the budget by more than 5%%. Reduce memory or commit a reviewed update to %s with the growth",
			strings.Join(exceeded, ", "), path)
	}
	return nil
}
