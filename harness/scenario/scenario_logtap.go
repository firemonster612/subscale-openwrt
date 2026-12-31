// Live daemon logs: `tailscale debug daemon-logs` and a raw LocalAPI logtap listener while
// bugreport logs its lines, with logging off (the harness default, with a log target set
// so that any upload would show) and on. A third listener stops reading after it connects.
// Our daemon takes at most three listeners, and root at most four LocalAPI connections.
// Then `bugreport --diagnose` runs the doctor, whose lines are read from the daemon's
// stderr: the reference's listeners drop lines from a burst that fills their 16-entry
// channel, so a listener cannot show all of them.
// Transcripts keep only the lines the scenario causes, normalized, never other log text.

package scenario

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "logtap", nodes: 1, run: bodyRun(logtapScenario)})
}

// logtapMode is whether the daemon runs a step with logging off or on. Its value
// prefixes the step's transcript keys.
type logtapMode string

const (
	logsOff logtapMode = "off"
	logsOn  logtapMode = "on"
)

// env is the daemon's environment in mode, uploading to target if logging is on.
// The reference limits each log format to 5 lines and then one per 5 s; ours never
// does, as the reference with TS_DEBUG_LOG_RATE=all.
func (m logtapMode) env(target string) []string {
	return []string{"TS_LOG_TARGET=" + target, "TS_NO_LOGS_NO_SUPPORT=" + strconv.FormatBool(m == logsOff), "TS_DEBUG_LOG_RATE=all"}
}

// listenerArgs are the `debug daemon-logs` flags of the step's CLI listener.
func (m logtapMode) listenerArgs() []string {
	if m == logsOn {
		return []string{"--time", "--verbose=1"}
	}
	return nil
}

// daemonLogs is the transcript record of what the CLI listener saw.
type daemonLogs struct {
	Args  []string `json:"args"`
	Lines []string `json:"lines"`
}

// unconnectedListener is the transcript record of a CLI listener that never connected,
// in a daemon built without logtail.
type unconnectedListener struct {
	Connected bool   `json:"connected"`
	Stderr    string `json:"stderr"`
}

// deniedCommand is the transcript record of a write command run as nobody.
type deniedCommand struct {
	Stderr string `json:"stderr"`
	Stdout string `json:"stdout"`
}

func logtapScenario(r scenarioRun) error {
	sink, err := startLogSink(r.t)
	if err != nil {
		return err
	}
	l := &logtailRun{scenarioRun: r, sink: sink}
	for _, mode := range []logtapMode{logsOff, logsOn} {
		s := logtapStep{logtailRun: l, mode: mode, n: r.nodes[0]}
		if err := s.run(); err != nil {
			return fmt.Errorf("%s: %w", mode, err)
		}
	}
	return nil
}

// logtapStep restarts node0 in one mode and records what its listeners saw.
type logtapStep struct {
	*logtailRun
	mode logtapMode
	n    *node
}

func (s logtapStep) record(what string, value any) {
	s.logtailRun.record(string(s.mode)+"."+what, value)
}

func (s logtapStep) run() error {
	before := s.sink.count()
	if err := s.restart(s.n.impl, s.mode.env(s.sink.url), nil, s.state("Running")); err != nil {
		return err
	}
	if s.mode == logsOff {
		if err := s.deniedCommands(); err != nil {
			return err
		}
	}
	plain, stopPlain, err := cliListener(s.ctx, s.n, s.mode.listenerArgs()...)
	if err != nil {
		return err
	}
	defer stopPlain()
	if !plain.waitFor(s.ctx, "[logtap connected]") {
		return s.recordUnconnected(stopPlain())
	}
	if err := s.daemonLogsDenied(); err != nil {
		return err
	}
	raw, head, stopRaw, err := rawListener(s.ctx, s.n)
	if err != nil {
		return err
	}
	defer stopRaw()
	stalled, stalledStatus, err := stalledListener(s.n)
	if err != nil {
		return err
	}
	defer stalled.Close()
	s.record("raw-head", head)
	s.record("stalled-head", stalledStatus)
	started, finished, err := s.bugreports(plain, raw)
	if err != nil {
		return err
	}
	s.recordStalled(stalled)
	stopRaw()
	s.record("daemon-logs", daemonLogs{Args: s.mode.listenerArgs(), Lines: logtapCaused(plain.snapshot(), started, finished)})
	s.record("raw", logtapShapes(raw.snapshot()))
	s.record("daemon-logs-stderr", stopPlain())
	if err := s.diagnose(); err != nil {
		return err
	}
	s.recordUploads(before)
	return nil
}

// deniedCommands records write commands run as nobody: any command's access-denied error
// gets RunWithContext's sudo and --operator hint.
func (s logtapStep) deniedCommands() error {
	for _, args := range [][]string{{"logout"}, {"set", "--hostname=denied"}} {
		stdout, stderr, code, err := s.n.cliAs(s.ctx, 65534, args...)
		if err != nil {
			return err
		}
		stderr = strings.ReplaceAll(stderr, s.n.socket(), "<socket>")
		if code != 1 || !strings.Contains(stderr, "\n\nUse 'sudo tailscale --socket=<socket> "+strings.Join(args, " ")+"'.\n") {
			return fmt.Errorf("%s as nobody: exit %d, stdout %q, stderr %q", args[0], code, stdout, stderr)
		}
		s.logtailRun.record("denied."+args[0], deniedCommand{Stderr: stderr, Stdout: stdout})
	}
	return nil
}

// recordUnconnected records a CLI listener that never saw the logtap connection, which
// only a daemon built without logtail may do.
func (s logtapStep) recordUnconnected(stderr string) error {
	omitted, err := s.n.omits("logtail")
	if err != nil {
		return err
	}
	if !omitted {
		return fail("daemon-logs did not observe the logtap connection; stderr %q", stderr)
	}
	s.record("daemon-logs", unconnectedListener{Connected: false, Stderr: stderr})
	return nil
}

// daemonLogsDenied records `debug daemon-logs` refused to nobody.
func (s logtapStep) daemonLogsDenied() error {
	stdout, stderr, code, err := s.n.cliAs(s.ctx, 65534, "debug", "daemon-logs")
	if err != nil {
		return err
	}
	stderr = strings.ReplaceAll(stderr, s.n.socket(), "<socket>")
	want := "Access denied: logtap access denied\n\nUse 'sudo tailscale --socket=<socket> debug daemon-logs'.\n" +
		"To not require root, use 'sudo tailscale set --operator=$USER' once.\n"
	if code != 1 || stdout != "" || stderr != want {
		return fail("daemon-logs as nobody: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	s.record("daemon-logs-denied", stderr)
	return nil
}

// bugreports runs bugreport four ways and waits until both listeners see its last line.
func (s logtapStep) bugreports(plain, raw *logLines) (start, end time.Time, err error) {
	for _, args := range [][]string{{"bugreport", "logtap note"}, {"bugreport", strings.Repeat("n", 700)}, {"bugreport"}, {"bugreport", "--record"}} {
		start = time.Now()
		stdout, stderr, code, err := cliInput(s.ctx, s.n, "\n", args...)
		end = time.Now()
		if err != nil {
			return start, end, err
		}
		s.record("cli", cliResult{Args: args, Exit: code, Stderr: stderr, Stdout: redactBugMarker(stdout)})
	}
	if !plain.waitFor(s.ctx, "user bugreport end:") {
		return start, end, fail("daemon-logs did not observe the final bugreport line")
	}
	if !raw.waitFor(s.ctx, "user bugreport end:") {
		return start, end, fail("raw logtap did not observe the final bugreport line")
	}
	return start, end, nil
}

// recordStalled records that the daemon still answers, and the stalled listener is
// still connected, after the burst the stalled listener never read.
func (s logtapStep) recordStalled(stalled net.Conn) {
	_, statusErr := s.n.status(s.ctx)
	s.record("daemon-answers-with-stalled-listener", statusErr == nil)
	_ = stalled.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, readErr := stalled.Read(make([]byte, 1))
	stalled.Close()
	s.record("stalled-still-connected", readErr == nil)
}

// diagnose runs `bugreport --diagnose` and records the doctor's lines on stderr.
func (s logtapStep) diagnose() error {
	wait, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		routes, err := inspectNetns(wait, s.n, "ip", "-6", "route", "show", "table", "local", "dev", "eth0")
		return strings.Contains(routes, "local fe80:"), err
	}); err != nil {
		return fmt.Errorf("waiting for eth0's IPv6 link-local route before diagnosis: %w", err)
	}
	logPath := filepath.Join(filepath.Dir(s.n.dir), "node0.log")
	before, _ := os.ReadFile(logPath)
	args := []string{"bugreport", "--diagnose"}
	stdout, stderr, code, err := s.n.cli(s.ctx, args...)
	if err != nil {
		return err
	}
	s.record("cli", cliResult{Args: args, Exit: code, Stderr: stderr, Stdout: redactBugMarker(stdout)})
	after, _ := os.ReadFile(logPath)
	if len(after) < len(before) {
		return fail("daemon log shrank")
	}
	s.record("diagnose", logtapDiag(string(after[len(before):])))
	return nil
}

// recordUploads records that nothing reached the log sink since before with logging off,
// and that something did with it on.
func (s logtapStep) recordUploads(before int) {
	if s.mode == logsOff {
		s.record("uploads", len(s.sink.since(s.ctx, before, 3*time.Second)))
		return
	}
	s.record("uploaded", len(s.sink.since(s.ctx, before, 12*time.Second)) > 0)
}
