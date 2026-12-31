// Package memory measures kernel memory use for scenario daemons and probes.
package memory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Usage struct {
	RSSAnon, VMHWM, PrivateRSS int64
}

// RSS holds the instantaneous resident sizes, in kB, from /proc/PID/status.
type RSS struct {
	Anon, Total int64
}

func memoryFields(report string) (map[string]int64, error) {
	fields := map[string]int64{}
	for _, line := range strings.Split(report, "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		switch parts[0] {
		case "RssAnon:", "VmRSS:", "VmHWM:", "Private_Clean:", "Private_Dirty:":
			var name, unit string
			var kb int64
			if _, err := fmt.Sscanf(line, "%s %d %s", &name, &kb, &unit); err != nil || kb < 0 || unit != "kB" {
				return nil, fmt.Errorf("invalid memory field: %s", line)
			}
			if _, exists := fields[name]; exists {
				return nil, fmt.Errorf("duplicate memory field: %s", name)
			}
			fields[name] = kb
		}
	}
	return fields, nil
}

// ParseStatus returns the anonymous RSS and high-water mark from /proc/PID/status.
func ParseStatus(report string) (Usage, error) {
	fields, err := memoryFields(report)
	if err != nil {
		return Usage{}, err
	}
	anon, haveAnon := fields["RssAnon:"]
	hwm, haveHWM := fields["VmHWM:"]
	if !haveAnon || !haveHWM {
		return Usage{}, fmt.Errorf("status is missing RssAnon or VmHWM")
	}
	return Usage{RSSAnon: anon, VMHWM: hwm}, nil
}

func currentRSS(report string) (RSS, error) {
	fields, err := memoryFields(report)
	if err != nil {
		return RSS{}, err
	}
	anon, haveAnon := fields["RssAnon:"]
	total, haveTotal := fields["VmRSS:"]
	if !haveAnon || !haveTotal {
		return RSS{}, fmt.Errorf("status is missing RssAnon or VmRSS")
	}
	return RSS{Anon: anon, Total: total}, nil
}

// Parse reads the status and smaps_rollup fields a process reports about itself.
func Parse(report string) (Usage, error) {
	fields, err := memoryFields(report)
	if err != nil {
		return Usage{}, err
	}
	for _, field := range []string{"RssAnon:", "VmHWM:", "Private_Clean:", "Private_Dirty:"} {
		if _, ok := fields[field]; !ok {
			return Usage{}, fmt.Errorf("memory report is missing %s", field)
		}
	}
	return Usage{fields["RssAnon:"], fields["VmHWM:"], fields["Private_Clean:"] + fields["Private_Dirty:"]}, nil
}

func (m Usage) String() string {
	return fmt.Sprintf("peak RssAnon %d kB; VmHWM %d kB; private RSS %d kB", m.RSSAnon, m.VMHWM, m.PrivateRSS)
}

// The balanced tier's ceilings from AGENTS.md also apply to C probes. A test
// keeps these values and test/support/memory.h in sync.
const (
	RSSAnonCeilingKB = 3 * 1024
	VMHWMCeilingKB   = 8 * 1024
)

// Ceiling is a daemon's limit on peak RssAnon and VmHWM, in kB.
type Ceiling struct {
	RSSAnonKB, VMHWMKB int64
}

// Each tier's ceilings (docs/TIERS.md). Desktop allows for the desktop
// tier's bulk pipeline rings and threads.
var (
	Eco      = Ceiling{2 * 1024, 6 * 1024}
	Balanced = Ceiling{RSSAnonCeilingKB, VMHWMCeilingKB}
	Max      = Ceiling{RSSAnonCeilingKB, 10 * 1024}
	Desktop  = Ceiling{8 * 1024, 24 * 1024}
)

// Profile is a build's resource tier, as make writes it to build-profile.
type Profile string

const (
	EcoProfile      Profile = "eco"
	BalancedProfile Profile = "balanced"
	MaxProfile      Profile = "max"
)

func (p Profile) Ceiling() Ceiling {
	switch p {
	case EcoProfile:
		return Eco
	case MaxProfile:
		return Max
	}
	return Balanced
}

// DaemonProfile reads make's profile metadata beside the selected binary.
// Binaries without metadata use the balanced budgets.
func DaemonProfile(binary string) (Profile, error) {
	binary, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return "", err
	}
	stamp := filepath.Join(filepath.Dir(binary), "build-profile")
	data, err := os.ReadFile(stamp)
	if errors.Is(err, os.ErrNotExist) {
		return BalancedProfile, nil
	}
	if err != nil {
		return "", err
	}
	switch profile := Profile(strings.TrimSpace(string(data))); profile {
	case EcoProfile, BalancedProfile, MaxProfile:
		return profile, nil
	default:
		return "", fmt.Errorf("%s: unknown build profile %q", stamp, profile)
	}
}

// Check applies the balanced ceiling to probes and auxiliary processes.
func (m Usage) Check() error {
	return m.CheckAgainst(Balanced)
}

// CheckAgainst fails when either peak exceeds c.
func (m Usage) CheckAgainst(c Ceiling) error {
	if m.RSSAnon > c.RSSAnonKB {
		return fmt.Errorf("peak RssAnon %d kB exceeds %d kB", m.RSSAnon, c.RSSAnonKB)
	}
	if m.VMHWM > c.VMHWMKB {
		return fmt.Errorf("total VmHWM %d kB exceeds %d kB", m.VMHWM, c.VMHWMKB)
	}
	return nil
}
