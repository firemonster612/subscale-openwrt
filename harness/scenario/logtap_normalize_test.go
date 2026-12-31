package scenario

import (
	"slices"
	"testing"
	"time"
)

func TestLogtapRecordingTiming(t *testing.T) {
	const prefix = `debugging logging for component "magicsock" enabled for `
	const deadline = "2026-12-02T09:23:24Z"
	const normalized = prefix + "12h0m0s (until <time>)"
	const delayed = prefix + "11h59m59s (until " + deadline + ")"
	const wrongDeadline = prefix + "12h0m0s (until 2026-12-02T10:23:24Z)"
	const wrongFormat = prefix + "43200s (until " + deadline + ")"
	start := time.Date(2026, 12, 1, 21, 23, 24, 0, time.UTC)

	for _, test := range []struct {
		name    string
		line    string
		elapsed time.Duration
		want    string
	}{
		{"normal", prefix + "12h0m0s (until " + deadline + ")", 100 * time.Millisecond, normalized},
		{"slow state write", delayed, time.Second, normalized},
		{"wrong duration", delayed, 100 * time.Millisecond, delayed},
		{"wrong deadline", wrongDeadline, time.Second, wrongDeadline},
		{"wrong format", wrongFormat, time.Second, wrongFormat},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := logtapCaused([]string{test.line}, start, start.Add(test.elapsed))
			if !slices.Equal(got, []string{test.want}) {
				t.Fatalf("logtap output = %q, want %q", got, test.want)
			}
		})
	}
}
