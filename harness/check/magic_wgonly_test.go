package check

import (
	"errors"
	"testing"
)

func TestWGOnlyPingResult(t *testing.T) {
	for _, tc := range []struct {
		line    string
		ok      bool
		timeout bool
	}{
		{"ping ok", true, false},
		{"ping timeout", false, true},
		{"ping okay", false, false},
		{"", false, false},
	} {
		err := wgOnlyPingResult(tc.line)
		if (err == nil) != tc.ok || errors.Is(err, errWGOnlyPingTimeout) != tc.timeout {
			t.Errorf("wgOnlyPingResult(%q) = %v", tc.line, err)
		}
	}
}
