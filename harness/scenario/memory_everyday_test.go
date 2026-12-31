// Check which everyday measurements gate each build profile.

package scenario

import (
	"strings"
	"testing"

	"subscale/harness/memory"
)

func TestEverydayBudgetsByProfile(t *testing.T) {
	budgets := map[string]int64{}
	var samples [everydayRuns]everydaySamples
	for i, state := range everydayStates {
		budgets[state+".RssAnon"] = 100
		budgets[state+".VmRSS"] = 100
		for run := range samples {
			samples[run][i] = memory.RSS{Anon: 105, Total: 106}
		}
	}

	path, fields := everydayBudget(memory.MaxProfile)
	if err := reportEveryday(path, fields, budgets, samples); err != nil {
		t.Fatal(err)
	}
	path, fields = everydayBudget(memory.BalancedProfile)
	if err := reportEveryday(path, fields, budgets, samples); err == nil || !strings.Contains(err.Error(), "waiting-for-login.VmRSS") {
		t.Fatalf("balanced VmRSS over budget: got %v", err)
	}
}
