// Read process-wide CPU time, which Linux aggregates across the daemon's threads.

package scenario

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func clockTicks(ctx context.Context) (int, error) {
	raw, err := exec.CommandContext(ctx, "getconf", "CLK_TCK").Output()
	if err != nil {
		return 0, fmt.Errorf("getconf CLK_TCK: %w", err)
	}
	hz, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || hz <= 0 {
		return 0, fmt.Errorf("invalid CLK_TCK %q", raw)
	}
	return hz, nil
}

type daemonCPU struct{ user, system uint64 }

func (n *node) procDir() string { return fmt.Sprintf("/proc/%d", n.cmd.Process.Pid) }

func (n *node) cpuTicks() (daemonCPU, error) {
	path := n.procDir() + "/stat"
	raw, err := os.ReadFile(path)
	if err != nil {
		return daemonCPU{}, err
	}
	// The comm field may contain spaces and parentheses.
	end := strings.LastIndexByte(string(raw), ')')
	fields := strings.Fields(string(raw)[end+1:])
	if end < 0 || len(fields) < 13 {
		return daemonCPU{}, fmt.Errorf("invalid %s", path)
	}
	user, userErr := strconv.ParseUint(fields[11], 10, 64)
	system, systemErr := strconv.ParseUint(fields[12], 10, 64)
	if userErr != nil || systemErr != nil {
		return daemonCPU{}, fmt.Errorf("invalid CPU ticks in %s: %q %q", path, fields[11], fields[12])
	}
	return daemonCPU{user, system}, nil
}
