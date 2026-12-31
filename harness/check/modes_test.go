package check

import (
	"context"
	"strings"
	"testing"
)

func TestModesRun(t *testing.T) {
	var ran string
	m := modes{
		"":  func(context.Context) error { ran = "bare"; return nil },
		"x": func(context.Context) error { ran = "x"; return nil },
	}
	for _, test := range []struct {
		args    []string
		ran     string
		wantErr string
	}{
		{[]string{"c"}, "bare", ""},
		{[]string{"c", "x"}, "x", ""},
		{[]string{"c", "typo"}, "", `unknown mode ["typo"]; expected x, or no arguments`},
		{[]string{"c", "x", "extra"}, "", `unknown mode ["x" "extra"]`},
	} {
		ran = ""
		err := m.run(t.Context(), "mode", test.args)
		if ran != test.ran || (err == nil) != (test.wantErr == "") || err != nil && !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%q: ran %q, error %v; want ran %q, error %q", test.args, ran, err, test.ran, test.wantErr)
		}
	}
	needsOne := modes{"a": m["x"], "b": m["x"]}
	if err := needsOne.run(t.Context(), "case", []string{"c"}); err == nil || !strings.Contains(err.Error(), "unknown case []; expected a, or b") {
		t.Errorf("bare run of a check with no bare mode: %v", err)
	}
}
