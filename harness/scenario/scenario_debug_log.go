// Exercise debug-log's HTTP contract and its effect on live daemon logs.

package scenario

import (
	"encoding/json"
	"fmt"
	"strings"
)

func init() {
	register(scenarioDef{name: "debug-log", nodes: 2, setup: func(r *scenarioRun) error {
		r.nodeEnv = append(r.nodeEnv, "TS_DEBUG_LOG_RATE=all")
		return nil
	}, run: idleRun(debugLog)})
}

func debugLog(r scenarioRun) error {
	n := r.nodes[1]
	debugOmitted, err := n.omits("debug")
	if err != nil {
		return err
	}
	logtailOmitted, err := n.omits("logtail")
	if err != nil {
		return err
	}
	var logs *logLines
	if !debugOmitted && !logtailOmitted {
		var stop func()
		logs, _, stop, err = rawListener(r.ctx, n)
		if err != nil {
			return err
		}
		defer stop()
	}
	for _, req := range []struct{ method, input, logged string }{
		{"GET", "", ""},
		{"POST", `{"lines":["debug-log-malformed",3]}`, ""},
		{"POST", `null`, ""},
		{"POST", `{"lines":["debug-log-default %s"]}`, "debug-log: debug-log-default %s"},
		{"POST", `{"Prefix":"custom","Lines":["debug-log-custom"]}`, "custom: debug-log-custom"},
	} {
		status, body, err := n.localAPIRequest(r.ctx, req.method, "/localapi/v0/debug-log", req.input)
		if err != nil {
			return err
		}
		r.record("debug-log.response", localAPIStatus{Method: req.method, Status: status, Body: body})
		if logs != nil && req.logged != "" {
			if status != 204 || !logs.waitFor(r.ctx, req.logged) {
				return fmt.Errorf("debug-log: status %d, missing log %q", status, req.logged)
			}
		}
	}
	if logs == nil {
		return nil
	}
	if err := debugLogBatches(r, n, logs); err != nil {
		return err
	}
	for _, raw := range logs.snapshot() {
		var entry struct{ Text string }
		if json.Unmarshal([]byte(raw), &entry) == nil && strings.Contains(entry.Text, "debug-log-") {
			r.record("debug-log.entry", entry.Text)
		}
	}
	return nil
}

func debugLogBatches(r scenarioRun, n *node, logs *logLines) error {
	long := strings.Repeat("x", (16<<10)-32) + "long-tail"
	for _, request := range []struct {
		body   string
		marker string
	}{
		{`{"lines":[` + strings.Repeat(`"short",`, 60) + `"paced-tail"]}`, "debug-log: paced-tail"},
		{`{"padding":"` + strings.Repeat(" ", 220<<10) + `","lines":["` + long + `","nul\u0000tail"]}`, "debug-log: " + long},
	} {
		status, _, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/debug-log", request.body)
		if err != nil || status != 204 || !logs.waitFor(r.ctx, request.marker) {
			return fmt.Errorf("debug-log batch: HTTP %d, expected marker of %d bytes: %v", status, len(request.marker), err)
		}
	}
	if !logs.waitFor(r.ctx, `debug-log: nul\u0000tail`) {
		return fail("debug-log truncated the line at its embedded NUL")
	}
	r.record("debug-log.batches", "paced, long and NUL-containing lines received")
	return nil
}
