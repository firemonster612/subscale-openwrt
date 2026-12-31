// Log uploads: node0's daemon restarts with logging off by TS_NO_LOGS_NO_SUPPORT, then
// by --no-logs-no-support, then on against the harness log sink, then as the other
// implementation's daemon on the same logs directory, then as itself again, and finally
// with a system policy LogTarget that wins over TS_LOG_TARGET, so the last daemon (the
// one measured) is uploading.

package scenario

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "logtail", nodes: 1, run: bodyRun(logtailScenario)})
}

// logtailStep is one restart of node0 and what the scenario records of it.
type logtailStep struct {
	name      string
	impl      pairing
	env, args []string
	// run restarts the daemon and records the step: (*logtailRun).step or .audit.
	run func(*logtailRun, logtailStep) error
	// first reads the log ID file and records the Hostinfo log fields.
	first bool
	// bugreport runs `tailscale bugreport` once the daemon runs.
	bugreport bool
	// uploads is what step records of the uploads after the restart.
	uploads logtailUploads
}

type logtailUploads int

const (
	uploadCount     logtailUploads = iota // logging is off: how many arrive anyway
	uploadPaths                           // the paths the uploads went to
	uploadTargets                         // which of the policy's and the variable's targets got one
	uploadBugreport                       // whether the bugreport's upload arrives, and a summary
)

type logtailRun struct {
	scenarioRun
	sink                  *logSink
	key                   key.NodePublic
	conf, private, public string
}

func logtailScenario(r scenarioRun) error {
	sink, err := startLogSink(r.t)
	if err != nil {
		return err
	}
	l := &logtailRun{scenarioRun: r, sink: sink}
	l.key, err = r.nodes[0].nodeKey(r.ctx)
	if err != nil {
		return err
	}
	target := "TS_LOG_TARGET=" + sink.url
	on := []string{target, "TS_NO_LOGS_NO_SUPPORT=false"}
	impl := r.nodes[0].impl
	// The policy's target, with url.Parse's case-insensitive scheme, beats the variable's.
	policy := filepath.Join(filepath.Dir(r.nodes[0].dir), "logtail-policy.json")
	policyTarget := strings.Replace(sink.url, "http://", "HTTP://", 1) + "/policy"
	if err := os.WriteFile(policy, []byte(`{"LogTarget":"`+policyTarget+`"}`), 0o644); err != nil {
		return err
	}
	policyEnv := []string{target + "/env", "TS_NO_LOGS_NO_SUPPORT=false"}
	step, audit := (*logtailRun).step, (*logtailRun).audit
	for _, s := range []logtailStep{
		// "t" is one of strconv.ParseBool's spellings, which every opt-out check accepts.
		{name: "env-off", impl: impl, env: []string{target, "TS_NO_LOGS_NO_SUPPORT=t"}, run: step,
			first: true, bugreport: true, uploads: uploadCount},
		{name: "flag-off", impl: impl, env: on, args: []string{"--no-logs-no-support"}, run: step,
			bugreport: true, uploads: uploadCount},
		{name: "audit", impl: impl, env: on, args: []string{"--no-logs-no-support"}, run: audit},
		{name: "on", impl: impl, env: on, run: step, bugreport: true, uploads: uploadBugreport},
		{name: "swapped", impl: impl.otherDaemon(), env: on, run: step, uploads: uploadPaths},
		{name: "back", impl: impl, env: on, run: step, uploads: uploadPaths},
		{name: "policy", impl: impl, env: policyEnv, args: []string{"--syspolicy-file=" + policy}, run: step,
			uploads: uploadTargets},
	} {
		if err := s.run(l, s); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	return nil
}

// restart starts node0's daemon again and waits until done holds.
func (l *logtailRun) restart(impl pairing, env, args []string, done func() bool) error {
	n := l.nodes[0]
	n.env, n.daemonArgs = env, args
	if err := n.restart(l.ctx, impl); err != nil {
		return err
	}
	return l.wait(done)
}

func (l *logtailRun) wait(done func() bool) error {
	wait, cancel := context.WithTimeout(l.ctx, 20*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) { return done(), nil }); err != nil {
		return fail("waiting for node0: %v", err)
	}
	return nil
}

// health is node0's health warning containing text, or "".
func (l *logtailRun) health(text string) string {
	s, _ := l.nodes[0].status(l.ctx)
	for _, h := range s.Health {
		if strings.Contains(h, text) {
			return h
		}
	}
	return ""
}

func (l *logtailRun) state(want string) func() bool {
	return func() bool {
		s, err := l.nodes[0].status(l.ctx)
		return err == nil && s.BackendState == want
	}
}

// step restarts node0 and records what its logging did.
func (l *logtailRun) step(s logtailStep) error {
	name, n := s.name, l.nodes[0]
	logPath := filepath.Join(filepath.Dir(n.dir), "node0.log")
	offset := int64(0)
	if fi, err := os.Stat(logPath); err == nil {
		offset = fi.Size()
	}
	before := l.sink.count()
	if err := l.restart(s.impl, s.env, s.args, l.state("Running")); err != nil {
		return err
	}
	if s.first {
		l.readConf(n.dir)
	} else {
		conf, _ := os.ReadFile(filepath.Join(n.dir, "tailscaled.log.conf"))
		l.record(name+".conf-unchanged", string(conf) == l.conf)
	}
	l.record(name+".stderr", l.stderr(logPath, offset))
	if s.first {
		hi := l.t.control.Node(l.key).Hostinfo
		l.record("hostinfo.BackendLogID", l.logID(hi.BackendLogID()))
		l.record("hostinfo.NoLogsNoSupport", hi.NoLogsNoSupport())
		l.flush(name+".c2n-flush-get", "GET")
	}
	if s.bugreport {
		l.bugreport(name)
	}
	l.flush(name+".c2n-flush", "POST")
	switch s.uploads {
	case uploadCount:
		l.record(name+".uploads", len(l.sink.since(l.ctx, before, 4*time.Second)))
		return nil
	case uploadTargets:
		l.record(name+".targets", l.targets(before))
		return nil
	case uploadPaths:
		l.record(name+".paths", l.paths(l.sink.since(l.ctx, before, 12*time.Second)))
		return nil
	}
	wait, cancel := context.WithTimeout(l.ctx, 12*time.Second)
	defer cancel()
	var uploads []logUpload
	err := sys.WaitFor(wait, func() (bool, error) {
		uploads = l.sink.since(l.ctx, before, 0)
		for _, upload := range uploads {
			for _, entry := range upload.Entries {
				if slices.Contains(entry.Keys, "UserBugReportOS") {
					return true, nil
				}
			}
		}
		return false, nil
	})
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("waiting for bugreport upload: %w", err)
	}
	// A daemon built without logtail never uploads: record what arrived, and let the
	// comparison with the reference built the same way judge it.
	l.record(name+".bugreport-upload", err == nil)
	l.record(name+".uploads", l.summary(uploads))
	return nil
}

// audit restarts node0 opted out while control requires logging (DataPlaneAuditLogs): it
// saves WantRunning=false and reports the health error, so after a restart without the
// capability it stays stopped until up.
func (l *logtailRun) audit(s logtailStep) error {
	name, impl, env, args := s.name, s.impl, s.env, s.args
	required := tailcfg.NodeCapMap{nodecap.DataPlaneAuditLogs: nil}
	l.nodes[0].stop() // first, or the previous daemon, opted out too, would stop on it
	l.t.control.SetNodeCapMap(l.key, required)
	stopped := func() bool {
		body, err := l.nodes[0].localAPI(l.ctx, "/localapi/v0/prefs")
		var p struct{ WantRunning bool }
		return err == nil && json.Unmarshal([]byte(body), &p) == nil && !p.WantRunning
	}
	if err := l.restart(impl, env, args, stopped); err != nil {
		return err
	}
	// The reference shows the warning at its next health check, which a map response runs.
	text := "tailnet requires logging to be enabled"
	l.t.control.SetNodeCapMap(l.key, required)
	if err := l.wait(func() bool { return l.health(text) != "" }); err != nil {
		return err
	}
	l.record(name+".health", l.health(text))
	l.nodes[0].stop()
	l.t.control.SetNodeCapMap(l.key, nil)
	if err := l.restart(impl, env, args, l.state("Stopped")); err != nil {
		return err
	}
	l.record(name+".restarted", "Stopped")
	if _, stderr, code, err := l.nodes[0].cli(l.ctx, "up"); err != nil || code != 0 {
		return fail("up: exit %d: %v: %s", code, err, stderr)
	}
	return l.wait(l.state("Running"))
}

// targets waits for an upload to the policy's target and reports which targets got one.
// The previous daemon's last upload may land here too: the reference flushes on shutdown.
func (l *logtailRun) targets(before int) map[string]bool {
	got := map[string]bool{}
	_ = l.wait(func() bool {
		for _, u := range l.sink.since(l.ctx, before, 0) {
			for _, t := range []string{"/policy/", "/env/"} {
				got[t] = got[t] || strings.HasPrefix(u.Path, t)
			}
		}
		return got["/policy/"]
	})
	return got
}

// readConf records the log ID file with its IDs replaced, and keeps it for later steps.
func (l *logtailRun) readConf(dir string) {
	path := filepath.Join(dir, "tailscaled.log.conf")
	text, err := os.ReadFile(path)
	fi, statErr := os.Stat(path)
	if err != nil || statErr != nil {
		l.record("conf", "absent")
		return
	}
	var c struct{ Collection, PrivateID, PublicID string }
	_ = json.Unmarshal(text, &c)
	private, _ := hex.DecodeString(c.PrivateID)
	sum := sha256.Sum256(private)
	l.conf, l.private, l.public = string(text), c.PrivateID, c.PublicID
	shape := strings.NewReplacer(c.PrivateID, "PRIVATE", c.PublicID, "PUBLIC").Replace(l.conf)
	l.record("conf", map[string]any{"text": shape, "mode": fmt.Sprintf("%04o", fi.Mode().Perm()),
		"public-is-sha256-of-private": len(private) == 32 && hex.EncodeToString(sum[:]) == c.PublicID})
}

// stderr reports which of the reference's logging lines the daemon printed.
func (l *logtailRun) stderr(path string, offset int64) map[string]bool {
	text, _ := os.ReadFile(path)
	if int64(len(text)) > offset {
		text = text[offset:]
	}
	s := string(text)
	return map[string]bool{
		"disabled": strings.Contains(s, "You have disabled logging. Tailscale will not be able to provide support."),
		"target":   strings.Contains(s, "You have enabled a non-default log target."),
		"log-id":   l.public != "" && strings.Contains(s, "LogID: "+l.public),
	}
}

func (l *logtailRun) flush(k, method string) {
	out, err := c2nSend(l.ctx, l.t, l.key, c2nCase{method: method, target: "/logtail/flush"})
	if err != nil {
		l.record(k, err.Error())
		return
	}
	l.record(k, out)
}

// logID names the log ID file's public ID and leaves any other ID, such as zeros, as is.
func (l *logtailRun) logID(s string) string {
	if l.public == "" {
		return s
	}
	return strings.ReplaceAll(s, l.public, "<log id>")
}

var bugMarker = regexp.MustCompile(`(BUG-[0-9a-f]{64})-[0-9]{14}Z-[0-9a-f]{16}`)

func (l *logtailRun) bugreport(name string) {
	stdout, _, code, err := l.nodes[0].cli(l.ctx, "bugreport")
	marker := l.logID(bugMarker.ReplaceAllString(strings.TrimSpace(stdout), "$1-<time>-<random>"))
	l.record(name+".bugreport", map[string]any{"exit": code, "stdout": marker, "error": err != nil})
}

func (l *logtailRun) paths(uploads []logUpload) []string {
	seen := map[string]bool{}
	for _, u := range uploads {
		path := u.Method + " " + u.Path
		if l.private != "" {
			path = strings.ReplaceAll(path, l.private, "<private id>")
		}
		seen[path] = true
	}
	return sortedKeys(seen)
}

// summary checks the uploads' framing and envelopes without their text.
func (l *logtailRun) summary(uploads []logUpload) map[string]any {
	headers, textKeys, metaKeys, procs := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[uint64]bool{}
	framed, times, newlines, fields := true, true, true, true
	var seqs []uint64
	for _, u := range uploads {
		zstd := u.Header.Get("Content-Encoding") == "zstd"
		orig := u.Header.Get("Orig-Content-Length")
		framed = framed && u.Valid && (zstd == (orig != "")) && (!zstd || orig == fmt.Sprint(u.Decoded))
		for name := range u.Header {
			if zstd {
				headers[name] = true
			}
		}
		for _, e := range u.Entries {
			fields = fields && !e.BadV && !e.BadMetrics
			for _, k := range e.LogtailKeys {
				metaKeys[k] = true
			}
			if e.ProcSeq != 0 {
				seqs, procs[e.ProcID] = append(seqs, e.ProcSeq), true
				_, err := time.Parse(time.RFC3339Nano, e.ClientTime)
				times = times && err == nil
			}
			if !e.HasText {
				continue // a JSON log record, not a line of text
			}
			newlines = newlines && e.Newline
			for _, k := range e.Keys {
				if k != "v" && k != "metrics" {
					textKeys[k] = true
				}
			}
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	contiguous := len(seqs) > 0
	for i, s := range seqs {
		contiguous = contiguous && s == uint64(i+1)
	}
	return map[string]any{"paths": l.paths(uploads), "compressed-headers": sortedKeys(headers),
		"framing": framed, "text-entry-keys": sortedKeys(textKeys), "logtail-keys": sortedKeys(metaKeys),
		"one-process": len(procs) == 1 && !procs[0], "proc-seq-from-1": contiguous,
		"client-time-rfc3339": times, "text-ends-line": newlines, "v-and-metrics-valid": fields}
}
