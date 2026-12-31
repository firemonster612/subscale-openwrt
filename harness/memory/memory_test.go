// Check kernel field accounting and the two independent daemon ceilings.

package memory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryUsage(t *testing.T) {
	report := "VmHWM: 6000 kB\nVmRSS: 4500 kB\nRssAnon: 500 kB\nPrivate_Clean: 24 kB\nPrivate_Dirty: 300 kB\nAnonymous: 900 kB\nSwap: 400 kB\n"
	got, err := Parse(report)
	if err != nil || got != (Usage{500, 6000, 324}) {
		t.Fatalf("memory = %+v, %v", got, err)
	}
	for _, invalid := range []string{"", "VmHWM: 1 kB\n", "RssAnon: invalid\n", report + "RssAnon: 1 kB\n"} {
		if _, err := Parse(invalid); err == nil {
			t.Fatalf("accepted invalid report %q", invalid)
		}
	}
}

func TestProfileCeilings(t *testing.T) {
	for _, profile := range []struct {
		name      string
		anon, hwm int64
	}{
		{"eco", 2048, 6144},
		{"balanced", 3072, 8192},
		{"max", 3072, 10240},
		{"unmarked", 3072, 8192},
	} {
		t.Run(profile.name, func(t *testing.T) {
			dir := t.TempDir()
			binary := filepath.Join(dir, "subscaled")
			if err := os.WriteFile(binary, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if profile.name != "unmarked" {
				if err := os.WriteFile(filepath.Join(dir, "build-profile"), []byte(profile.name+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			buildProfile, err := DaemonProfile(binary)
			if err != nil {
				t.Fatal(err)
			}
			limit := buildProfile.Ceiling()
			atLimit := Usage{RSSAnon: profile.anon, VMHWM: profile.hwm}
			if err := atLimit.CheckAgainst(limit); err != nil {
				t.Fatal(err)
			}
			for _, over := range []Usage{{RSSAnon: profile.anon + 1}, {VMHWM: profile.hwm + 1}} {
				if err := over.CheckAgainst(limit); err == nil {
					t.Fatalf("accepted over-budget memory: %+v", over)
				}
			}
		})
	}
}

func TestCurrentRSSUsesResidentSize(t *testing.T) {
	status := "VmHWM: 6000 kB\nVmRSS: 4500 kB\nRssAnon: 500 kB\n"
	if got, err := currentRSS(status); err != nil || got != (RSS{Anon: 500, Total: 4500}) {
		t.Fatalf("currentRSS = %+v, %v", got, err)
	}
	if _, err := currentRSS("VmHWM: 6000 kB\nRssAnon: 500 kB\n"); err == nil {
		t.Fatal("currentRSS accepted status without VmRSS")
	}
}

func TestStartTimeIdentifiesProcess(t *testing.T) {
	first := startTime(os.Getpid())
	if first == "" || startTime(os.Getpid()) != first {
		t.Fatalf("start time %q is not stable for a live process", first)
	}
	m := &Monitor{pid: os.Getpid(), start: "0"} // a different process that held this PID
	m.sample()
	if m.usage.RSSAnon != 0 || m.err != nil {
		t.Fatalf("sampled a process whose start time does not match: %+v %v", m.usage, m.err)
	}
}
