// Reduce what the logtap scenario's listeners and the daemon's stderr saw to the lines
// the scenario causes, with times, keys, bug report markers and link-local addresses
// replaced, so the reference and ours compare.

package scenario

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	logtapMarker = regexp.MustCompile(`BUG-[0-9a-f]{64}-[0-9]{14}Z-[0-9a-f]{16}`)
	logtapTime   = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z `)
	logtapKey    = regexp.MustCompile(`(mkey|nodekey):[0-9a-f]{64}`)
	logtapKnob   = regexp.MustCompile(`^user bugreport: envknob: ([A-Z0-9_]+)=`)
	logtapLink   = regexp.MustCompile(`fe80::[0-9a-f:]+/128`)
	logtapStamp  = regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d `)
	logtapUntil  = regexp.MustCompile(` enabled for ([^ ]+) \(until ([^() ]+)\)$`)
)

// redactBugMarker replaces each bug report marker's log ID, time and random part.
func redactBugMarker(text string) string {
	return logtapMarker.ReplaceAllString(text, "BUG-<log id>-<time>-<random>")
}

// logtapDiag keeps doctor's lines from a daemon's stderr, sorted since the reference runs
// its checks in parallel, with random link-local addresses replaced. Our TUN device does
// not turn on the reference's checksum and segmentation offloads (TUNSETOFFLOAD), so of
// ts0's features only the line's presence is compared.
func logtapDiag(stderr string) []string {
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		text := logtapStamp.ReplaceAllString(line, "")
		if line, ok := strings.CutPrefix(text, "diag: "); ok {
			out = append(out, "diag: "+normalizeDoctorLine(line))
		}
	}
	sort.Strings(out)
	return out
}

func normalizeDoctorLine(line string) string {
	if strings.HasPrefix(line, "ethtool: ts0: features: [") {
		return "ethtool: ts0: features: [<offloads>]"
	}
	return logtapLink.ReplaceAllString(line, "fe80::<link-local>/128")
}

// logtapKnobs are the knobs both daemons report when set: ours lists only the knobs it
// reads, the reference every knob it has read (such as TS_ASSUME_NETWORK_UP_FOR_TEST).
var logtapKnobs = map[string]bool{"TS_DEBUG_LOG_RATE": true, "TS_DISABLE_PORTMAPPER": true, "TS_NO_LOGS_NO_SUPPORT": true}

// logtapCaused keeps the lines bugreport logs, and the connected line, normalized. Of the
// hostinfo line it keeps the fields both daemons report.
func logtapCaused(lines []string, started, finished time.Time) []string {
	var out []string
	for _, line := range lines {
		rest := logtapTime.ReplaceAllString(line, "<time> ")
		text := strings.TrimPrefix(rest, "<time> ")
		if strings.HasPrefix(text, `debugging logging for component "magicsock" `) {
			out = append(out, normalizeRecordingTime(rest, started, finished))
			continue
		}
		if text != "[logtap connected]" && !strings.HasPrefix(text, "user bugreport") {
			continue
		}
		if m := logtapKnob.FindStringSubmatch(text); m != nil && !logtapKnobs[m[1]] {
			continue
		}
		if hi, ok := strings.CutPrefix(text, "user bugreport hostinfo: "); ok {
			rest = strings.TrimSuffix(rest, text) + hostinfoLine(hi)
		}
		rest = logtapKey.ReplaceAllString(rest, "$1:<hex>")
		out = append(out, redactBugMarker(rest))
	}
	return out
}

// Both daemons save the deadline before rounding the remaining time. Keep
// timing differences only when the log cannot have come from this command.
func normalizeRecordingTime(line string, started, finished time.Time) string {
	fields := logtapUntil.FindStringSubmatch(line)
	if fields == nil {
		return line
	}
	const recording = 12 * time.Hour
	remaining, durationErr := time.ParseDuration(fields[1])
	deadline, deadlineErr := time.Parse(time.RFC3339, fields[2])
	minRemaining := (recording - finished.Sub(started)).Round(time.Second)
	if durationErr != nil || remaining.String() != fields[1] ||
		remaining != remaining.Round(time.Second) || remaining < minRemaining || remaining > recording ||
		deadlineErr != nil || deadline.UTC().Format(time.RFC3339) != fields[2] ||
		deadline.Before(started.Add(recording).Truncate(time.Second)) ||
		deadline.After(finished.Add(recording).Truncate(time.Second)) {
		return line
	}
	return strings.TrimSuffix(line, fields[0]) + " enabled for " + recording.String() + " (until <time>)"
}

// hostinfoLine is bugreport's hostinfo line reduced to whether its JSON is valid and the
// fields both daemons report.
func hostinfoLine(hostinfo string) string {
	var h map[string]any
	valid := json.Unmarshal([]byte(hostinfo), &h) == nil
	return fmt.Sprintf("user bugreport hostinfo: valid=%v OS=%v NoLogsNoSupport=%v ipnversion=%v hostname=%v machine=%v"+
		" distro=%v version=%v container=%v desktop=%v",
		valid, h["OS"], h["NoLogsNoSupport"], h["IPNVersion"] != nil, h["Hostname"] != nil, h["Machine"] != nil,
		h["Distro"], h["DistroVersion"], h["Container"], h["Desktop"])
}

// rawShapes is the transcript record of a raw logtap stream. Fields are in key order, as
// the record was first written from a map.
type rawShapes struct {
	// BugreportEntries lists each distinct shape of the entries bugreport logs.
	BugreportEntries []string `json:"bugreport-entries"`
	First            string   `json:"first"`
	JSONLines        bool     `json:"json-lines"`
}

// logtapShapes describes the raw entries bugreport logs, its lines and its UserBugReportOS
// record: their members, their logtail members, and whether the stream is newline-delimited
// JSON.
func logtapShapes(lines []string) rawShapes {
	shapes := map[string]bool{}
	valid := true
	for i, line := range lines {
		var entry map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &entry) != nil {
			valid = false
			continue
		}
		var text string
		_ = json.Unmarshal(entry["text"], &text)
		if i == 0 || !strings.HasPrefix(text, "user bugreport") && entry["UserBugReportOS"] == nil {
			continue
		}
		var meta map[string]json.RawMessage
		_ = json.Unmarshal(entry["logtail"], &meta)
		shapes[strings.Join(sortedKeys(entry), ",")+" logtail:"+strings.Join(sortedKeys(meta), ",")] = true
	}
	first := ""
	if len(lines) > 0 {
		first = lines[0]
	}
	return rawShapes{BugreportEntries: sortedKeys(shapes), First: first, JSONLines: valid}
}
