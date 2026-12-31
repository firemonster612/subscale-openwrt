// Compare logtail knob diagnostics and upload timing on the collector.

package scenario

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"tailscale.com/tailcfg"

	"subscale/harness/sys"
)

const logtailStarted = "logtail started"
const logtailProbe = "localapi: [PATCH] /localapi/v0/prefs\n"
const logtailWake = "logtail: try drain wake, numHTTP: "

func init() {
	register(scenarioDef{name: "logtail-knobs", nodes: 1, run: bodyRun(logtailKnobs)})
}

func logtailKnobs(r scenarioRun) error {
	n := r.nodes[0]
	if omitted, err := n.omits("logtail"); omitted || err != nil {
		return err
	}
	sink, err := startLogSink(r.t)
	if err != nil {
		return err
	}
	l := &logtailRun{scenarioRun: r, sink: sink}
	if err := l.invalidKnobs(); err != nil {
		return err
	}
	state := n.state
	n.state = filepath.Join(n.dir, "logtail-knobs.state")
	for _, step := range []struct {
		name, delay, debug, wakes string
		quiet, earliest, latest   time.Duration
	}{
		{"default", "", "", "", 2200 * time.Millisecond, 1600 * time.Millisecond, 5 * time.Second},
		{"delayed", "1.25s", "T", "TRUE", 1500 * time.Millisecond, time.Second, 1800 * time.Millisecond},
		{"immediate", "-1ns", "F", "false", time.Second, 0, time.Second},
	} {
		n.stop()
		before := sink.count()
		logPath := filepath.Join(filepath.Dir(n.dir), "node0.log")
		log, err := os.ReadFile(logPath)
		if err != nil {
			return err
		}
		n.env = append(logsOn.env(sink.url), "TS_DEBUG_LOGTAIL="+step.debug,
			"TS_DEBUG_LOGTAIL_WAKES="+step.wakes, "TS_DEBUG_LOGTAIL_FLUSHDELAY="+step.delay, "IN_TS_TEST=")
		if err := n.start(l.ctx, n.impl); err != nil {
			return err
		}
		// Let startup traffic drain before measuring an injected line against its own timestamp.
		if len(sink.since(l.ctx, before, 8*time.Second)) == 0 {
			return fail("%s: no startup upload", step.name)
		}
		select {
		case <-time.After(step.quiet):
		case <-l.ctx.Done():
			return l.ctx.Err()
		}
		if err := l.emitProbe(); err != nil {
			return err
		}
		delay, err := l.probeDelay(before)
		if err != nil {
			return err
		}
		if delay < step.earliest || delay > step.latest {
			return fail("%s: collector got the probe after %v, want %v to %v", step.name, delay, step.earliest, step.latest)
		}
		text, err := os.ReadFile(logPath)
		if err != nil {
			return err
		}
		stderr := string(text[len(log):])
		uploads := sink.since(l.ctx, before, 0)
		_, started := logtailProbeTime(uploads, logtailStarted)
		r.record(step.name+".upload-timing", true)
		r.record(step.name+".start-uploaded", started)
		r.record(step.name+".start-stderr", strings.Contains(stderr, logtailStarted+"\n"))
		r.record(step.name+".wake-stderr", logtailWakeRE.MatchString(stderr))
		_, wake := logtailProbeTime(uploads, logtailWake)
		r.record(step.name+".wake-uploaded", wake)
	}
	n.state = state
	env := append(logsOn.env(sink.url), "TS_DEBUG_LOGTAIL_FLUSHDELAY=0")
	if err := l.restart(n.impl, env, nil, l.state("Running")); err != nil {
		return err
	}
	return l.disableUploads()
}

var logtailWakeRE = regexp.MustCompile("(?m)^" + logtailWake + "[1-9][0-9]*$")

func (l *logtailRun) emitProbe() error {
	status, body, err := l.nodes[0].localAPIRequest(l.ctx, "PATCH", "/localapi/v0/prefs", "{")
	if err != nil || status != 400 {
		return fmt.Errorf("prefs probe: HTTP %d: %s (%v)", status, body, err)
	}
	return nil
}

func (l *logtailRun) probeDelay(before int) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(l.ctx, 8*time.Second)
	defer cancel()
	var delay time.Duration
	err := sys.WaitFor(ctx, func() (bool, error) {
		delay, _ = logtailProbeTime(l.sink.since(l.ctx, before, 0), logtailProbe)
		return delay != 0, nil
	})
	return delay, err
}

func logtailProbeTime(uploads []logUpload, probe string) (time.Duration, bool) {
	for _, u := range uploads {
		for _, e := range u.Entries {
			if e.probe == probe {
				when, err := time.Parse(time.RFC3339Nano, e.ClientTime)
				return u.received.Sub(when), err == nil
			}
		}
	}
	return 0, false
}

func (l *logtailRun) disableUploads() error {
	n := l.nodes[0]
	key, err := n.nodeKey(l.ctx)
	if err != nil {
		return err
	}
	debug := &tailcfg.Debug{DisableLogTail: true}
	if !l.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{KeepAlive: true, Debug: debug}) {
		return fail("could not send DisableLogTail keepalive")
	}
	before := l.sink.count()
	if err := l.emitProbe(); err != nil {
		return err
	}
	if _, err := l.probeDelay(before); err != nil {
		return fmt.Errorf("keepalive stopped uploads: %w", err)
	}
	l.record("keepalive.uploaded", true)

	logs, _, stop, err := rawListener(l.ctx, n)
	if err != nil {
		return err
	}
	defer stop()
	if !l.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{Debug: debug}) {
		return fail("could not send DisableLogTail map")
	}
	if err := l.wait(func() bool {
		stdout, _, code, err := n.cli(l.ctx, "bugreport")
		return err == nil && code == 0 && strings.HasPrefix(stdout, "BUG-NO-LOGS-NO-SUPPORT-")
	}); err != nil {
		return fmt.Errorf("DisableLogTail did not opt out: %w", err)
	}
	l.record("disabled.bugreport-opt-out", true)
	if !l.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{Debug: &tailcfg.Debug{}}) {
		return fail("could not send later map")
	}

	before = l.sink.count()
	status, body, err := n.localAPIRequest(l.ctx, "POST", "/localapi/v0/debug-log",
		`{"lines":["logtail disabled probe"]}`)
	if err != nil || status != 204 {
		return fmt.Errorf("disabled probe: HTTP %d: %s (%v)", status, body, err)
	}
	if !logs.waitFor(l.ctx, "debug-log: logtail disabled probe") {
		return fail("DisableLogTail stopped logtap")
	}
	l.record("disabled.logtap", true)
	l.record("disabled.uploads", len(l.sink.since(l.ctx, before, 2500*time.Millisecond)))
	return nil
}

func (l *logtailRun) invalidKnobs() error {
	n := l.nodes[0]
	n.stop()
	for _, knob := range []struct {
		name, value, want string
		args              []string
	}{
		{"TS_DEBUG_LOGTAIL", "yes", `invalid boolean environment variable TS_DEBUG_LOGTAIL value "yes"`, nil},
		{"TS_DEBUG_LOGTAIL_WAKES", "yes", `invalid boolean environment variable TS_DEBUG_LOGTAIL_WAKES value "yes"`, []string{"--version"}},
		{"TS_DEBUG_LOGTAIL_FLUSHDELAY", "2fortnights", `invalid TS_DEBUG_LOGTAIL_FLUSHDELAY: time: unknown unit "fortnights" in duration "2fortnights"`, nil},
	} {
		n.env = append(logsOn.env(l.sink.url), knob.name+"="+knob.value)
		n.daemonArgs = knob.args
		ctx, cancel := context.WithTimeout(l.ctx, 5*time.Second)
		code, err := n.runToExit(ctx, n.impl)
		cancel()
		if err != nil || code != 1 {
			return fmt.Errorf("%s: daemon exit %d: %v", knob.name, code, err)
		}
		log, err := os.ReadFile(n.log.Name())
		if err != nil {
			return err
		}
		if !strings.Contains(string(log), knob.want+"\n") {
			return fail("missing daemon diagnostic %q", knob.want)
		}
		l.record("invalid-knob", knob.want)
	}
	return nil
}
