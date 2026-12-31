// Sample each daemon's anonymous RSS throughout its lifetime, including startup.

package memory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Monitor samples one process's memory. Watch sets the fields; then the sampler goroutine
// alone writes them until it closes done, and Finish reads them only after that. samples
// is the one field read while sampling runs (a test waits on it), so it alone is atomic.
type Monitor struct {
	pid        int
	start      string // /proc/PID/stat starttime: same across exec, differs for a reused PID
	image      os.FileInfo
	observed   bool
	stop, done chan struct{}
	once       sync.Once
	usage      Usage
	err        error
	samples    atomic.Int64 // samples read so far
}

// Watch samples only executable's image, polling launchers every millisecond
// until exec, then sampling every 50 ms and once more in Finish.
func Watch(pid int, executable string) *Monitor {
	m := &Monitor{pid: pid, stop: make(chan struct{}), done: make(chan struct{})}
	m.image, m.err = os.Stat(executable)
	m.start = startTime(pid)
	m.sample()
	go func() {
		defer close(m.done)
		if m.image == nil || m.start == "" {
			return
		}
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		steady := false
		for {
			select {
			case <-m.stop:
				return
			case <-tick.C:
				if startTime(m.pid) != m.start {
					return
				}
				m.sample()
				if m.observed && !steady {
					tick.Reset(50 * time.Millisecond)
					steady = true
				}
			}
		}
	}()
	return m
}

// startTime returns field 22 of /proc/PID/stat, or "" if the process is gone.
func startTime(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	// comm (field 2) may contain spaces; fields after its closing ')' are fixed.
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return ""
	}
	fields := strings.Fields(string(data)[end+1:])
	if len(fields) < 20 {
		return ""
	}
	return fields[19]
}

func (m *Monitor) matches() bool {
	if m.image == nil || m.start == "" || startTime(m.pid) != m.start {
		return false
	}
	image, err := os.Stat(fmt.Sprintf("/proc/%d/exe", m.pid))
	return err == nil && os.SameFile(m.image, image)
}

// CurrentRSS reads both resident sizes from one status sample of the watched executable.
func (m *Monitor) CurrentRSS() (RSS, error) {
	data, err := m.readStatus()
	if err != nil {
		return RSS{}, err
	}
	return currentRSS(string(data))
}

func (m *Monitor) readStatus() ([]byte, error) {
	if !m.matches() {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", m.pid))
	if !m.matches() {
		return nil, os.ErrNotExist
	}
	return data, err
}

func (m *Monitor) sample() {
	data, err := m.readStatus()
	if err == os.ErrNotExist {
		return
	}
	if err == nil {
		var usage Usage
		usage, err = ParseStatus(string(data))
		if err == nil {
			m.samples.Add(1)
			m.observed = true
			m.usage.RSSAnon = max(m.usage.RSSAnon, usage.RSSAnon+memfdKB(m.pid))
			m.usage.VMHWM = max(m.usage.VMHWM, usage.VMHWM)
		}
	}
	if m.err == nil {
		m.err = err
	}
}

// memfdKB is the RAM held by pid's open memfds, in kB. Pages a daemon writes to a memfd
// are device RAM like heap, but RssAnon leaves them out (as shmem, or entirely when the
// memfd is written with pwrite and never mapped), so the RssAnon ceiling adds them.
// Each memfd counts once, however many descriptors share it.
func memfdKB(pid int) int64 {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	seen := map[uint64]bool{}
	var blocks int64
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		target, err := os.Readlink(path)
		if err != nil || !strings.HasPrefix(target, "/memfd:") {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || seen[st.Ino] {
			continue
		}
		seen[st.Ino] = true
		blocks += st.Blocks
	}
	return blocks * 512 / 1024
}

// Finish joins the sampler, samples the still-running daemon at the end, and
// retains private RSS as a diagnostic. Repeated calls return the same result.
func (m *Monitor) Finish() (Usage, error) {
	m.once.Do(func() {
		close(m.stop)
		<-m.done
		m.sample()
		if !m.observed && m.err == nil {
			m.err = fmt.Errorf("executable exited before a memory sample: %w", os.ErrNotExist)
		}
		if !m.matches() {
			return
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", m.pid))
		if !m.matches() {
			return
		}
		if err == nil {
			var fields map[string]int64
			fields, err = memoryFields(string(data))
			clean, haveClean := fields["Private_Clean:"]
			dirty, haveDirty := fields["Private_Dirty:"]
			if err == nil && (!haveClean || !haveDirty) {
				err = fmt.Errorf("private RSS missing from smaps_rollup")
			}
			m.usage.PrivateRSS = clean + dirty
		}
		if m.err == nil {
			m.err = err
		}
	})
	return m.usage, m.err
}
