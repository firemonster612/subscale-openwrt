// Report each daemon's sampled anonymous peak, total peak and private RSS.

package scenario

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"subscale/harness/memory"
)

func tsanRun() bool { return os.Getenv("UTS_SCENARIO_TSAN") == "1" }

// checkMemory allows instrumentation's RSS overhead while still sampling each process.
func checkMemory(usage memory.Usage, ceiling memory.Ceiling) error {
	if tsanRun() {
		return nil
	}
	return usage.CheckAgainst(ceiling)
}

// finishMemory stops sampling the running daemon and records its report, with
// our daemon's ceiling check, for memoryReport. It returns that lifetime's
// report and check. A daemon nobody samples records nothing.
func (n *node) finishMemory() (string, error) {
	report, err := n.takeMemorySample()
	if err != nil {
		n.memoryErr = errors.Join(n.memoryErr, err)
	}
	return report, err
}

// takeMemorySample keeps the report and leaves error reporting to the caller.
func (n *node) takeMemorySample() (string, error) {
	if n.memory == nil {
		return "", nil
	}
	usage, err := n.memory.Finish()
	n.memory = nil
	report := fmt.Sprintf("node%d: %s\n", n.index, usage)
	fmt.Printf("%s: %s", n.dir, report)
	if err == nil && n.impl.daemon == oursImpl {
		err = checkMemory(usage, n.ceiling)
	}
	n.memoryReports.WriteString(report)
	return report, err
}

// memoryReport returns the reports of every daemon lifetime on the node that
// has ended, and the failure of any. Stop the node first. Our daemon is always
// sampled, so a node that ran ours and recorded nothing fails.
func (n *node) memoryReport() (string, error) {
	if n.memoryReports.Len() == 0 && n.impl.daemon == oursImpl {
		return fmt.Sprintf("node%d: memory unavailable\n", n.index), fmt.Errorf("memory sampler was not started")
	}
	return n.memoryReports.String(), n.memoryErr
}

// level is the UTS_LEVEL the node's daemon sees: the last one in its environment.
func (n *node) level() string {
	level := ""
	for _, setting := range append(os.Environ(), n.env...) {
		if value, ok := strings.CutPrefix(setting, "UTS_LEVEL="); ok {
			level = value
		}
	}
	return level
}
