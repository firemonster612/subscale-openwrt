// Track certificate issuance growth separately from the daemon's lifetime ceiling.

package scenario

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"subscale/harness/memory"
)

func certRSS(n *node, phase string) (int64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps", n.cmd.Process.Pid))
	if err != nil {
		return 0, err
	}
	var rss int64
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Anonymous:") {
			var kb int64
			if _, err := fmt.Sscanf(line, "Anonymous: %d kB", &kb); err != nil {
				return 0, err
			}
			rss += kb
		}
	}
	return rss, os.WriteFile(filepath.Join(filepath.Dir(n.dir), "cert-"+phase+".smaps"), data, 0644)
}

func watchCertMemory(n *node) (func() error, error) {
	if n.memory == nil {
		return func() error { return nil }, nil
	}
	before, err := certRSS(n, "before")
	if err != nil {
		return nil, err
	}
	monitor := memory.Watch(n.cmd.Process.Pid, filepath.Join(n.dir, "tailscaled"))
	finished := false
	return func() error {
		if finished {
			return nil
		}
		finished = true
		usage, err := monitor.Finish()
		if err != nil {
			return err
		}
		idle, err := certRSS(n, "idle")
		fmt.Printf("cert memory: before=%d peak=%d idle=%d kB\n", before, usage.RSSAnon, idle)
		if err == nil && usage.RSSAnon > before+300 {
			return fmt.Errorf("certificate issuance grew RssAnon by %d kB, limit 300 kB", usage.RSSAnon-before)
		}
		return err
	}, nil
}
