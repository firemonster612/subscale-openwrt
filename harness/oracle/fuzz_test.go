// Check oracle field conventions against published vectors and tampered input.

package oracle

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestOracleKnownAnswers(t *testing.T) {
	for _, tc := range []struct {
		op    string
		input fields
		want  fields
	}{
		{"echo", fields{values: fieldValues{fieldHex: "00ff"}}, fields{values: fieldValues{fieldHex: "00ff"}}},
		{"blake2s256", fields{values: fieldValues{fieldHex: ""}},
			fields{values: fieldValues{fieldHex: "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"}}},
		// RFC 7748, section 6.1, Alice's public key.
		{
			"x25519",
			fields{values: fieldValues{
				fieldScalar: "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
				fieldPoint:  "09" + strings.Repeat("00", 31),
			}},
			fields{values: fieldValues{fieldHex: "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"}},
		},
		{
			"x25519",
			fields{values: fieldValues{fieldScalar: strings.Repeat("ff", 32), fieldPoint: strings.Repeat("00", 32)}},
			fields{values: fieldValues{fieldErr: "invalid public key"}},
		},
		{
			"chacha20poly1305_open",
			fields{values: fieldValues{fieldKey: strings.Repeat("00", 32), fieldNonce: strings.Repeat("00", 12), fieldHex: "00", fieldAad: ""}},
			fields{values: fieldValues{fieldErr: "authentication failed"}},
		},
	} {
		t.Run(tc.op, func(t *testing.T) {
			for _, op := range oracleOps {
				if op.name == tc.op {
					if got := op.reference(tc.input); !reflect.DeepEqual(got.values, tc.want.values) {
						t.Fatalf("got %v, want %v", got, tc.want)
					}
					return
				}
			}
			t.Fatal("operation missing from registry")
		})
	}
}

func TestOpenGeneratorIncludesValidAndTamperedCiphertext(t *testing.T) {
	for _, op := range oracleOps {
		if op.name != "chacha20poly1305_open" {
			continue
		}
		r := rand.New(rand.NewSource(1))
		valid, tampered := false, false
		for range 64 {
			got := op.reference(op.generate(r)).withKeys(op.name+" reply", op.replyKeys)
			valid = valid || got.get(fieldErr) == ""
			tampered = tampered || got.get(fieldErr) == "authentication failed"
		}
		if !valid || !tampered {
			t.Fatal("generator must exercise both authentication outcomes")
		}
		return
	}
	t.Fatal("open operation missing from registry")
}

func TestZstdOracleRejectsMissingDecode(t *testing.T) {
	input := fields{values: fieldValues{
		fieldHex:     "28b52ffd2003190000606263",
		fieldMutated: "01",
		fieldWincap:  "00040000",
	}}
	replyKeys := []fieldName{fieldHex, fieldErr}
	want := referenceZstd(input).withKeys("zstd reference", replyKeys)
	if want.get(fieldHex) != "606263" {
		t.Fatalf("Go decoder returned %v, want hex 606263", want.values)
	}
	reject := fail("corrupt").withKeys("zstd probe", replyKeys)
	if got := acceptZstd(input, want, reject); got.get(fieldErr) != "corrupt" {
		t.Fatalf("oracle hid the C rejection: %v", got.values)
	}
}

// fakeProbe writes a probe that answers echo requests correctly, then exits with status.
func fakeProbe(t *testing.T, status int) string {
	path := filepath.Join(t.TempDir(), "probe")
	script := fmt.Sprintf("#!/bin/sh\nsed -u 's/,\"op\":\"echo\"}/}/'\nexit %d\n", status)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFuzzFailsWhenProbeExitsNonZero(t *testing.T) {
	args := []string{"-op", "echo", "-n", "3", "-probe"}
	if err := fuzz(context.Background(), append(args, fakeProbe(t, 0))); err != nil {
		t.Fatalf("clean probe: %v", err)
	}
	err := fuzz(context.Background(), append(args, fakeProbe(t, 3)))
	if err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("probe exiting 3 after correct answers: got %v, want exit status 3", err)
	}
}

func TestFuzzFailsOnNullProbeReply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe")
	script := "#!/bin/sh\nread -r input\nprintf 'null\\n'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	err := fuzz(context.Background(), []string{"-op", "echo", "-n", "1", "-probe", path})
	if err == nil || err.Error() != "oracle mismatch" {
		t.Fatalf("got %v, want oracle mismatch", err)
	}
}

func TestRunOpRejectsUndeclaredProbeReplyField(t *testing.T) {
	p := &probe{
		encoder: json.NewEncoder(io.Discard),
		scanner: bufio.NewScanner(strings.NewReader(`{"hex":"01","undeclared":"02"}` + "\n")),
	}
	accepted := false
	o := oracleOp{
		name:      "replace-reply",
		replyKeys: []fieldName{fieldHex, fieldErr},
		examples:  []fields{{values: fieldValues{}}},
		reference: func(fields) fields { return verified(true) },
		accept: func(_, _, got fields) fields {
			accepted = true
			return fields{values: fieldValues{fieldHex: got.get(fieldHex)}}
		},
	}
	got, err := runOp(p, o, 1, 1)
	if got != opMismatched || err != nil || accepted {
		t.Fatalf("got result %v, error %v, accept called %v; want a mismatch before acceptance", got, err, accepted)
	}
}

// TestProbeOpsMatchOracle keeps cprobe's op list and ours the same set, so an op added on
// one side only fails here instead of as "unknown op" or a C op nothing sends.
func TestProbeOpsMatchOracle(t *testing.T) {
	def, err := os.ReadFile("../../test/probe/probe_ops.def")
	if err != nil {
		t.Fatal(err)
	}
	probe, err := probeOpNames(string(def))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range oracleOps {
		if !probe[o.name] {
			t.Errorf("oracle op %q has no OP(%s) line in test/probe/probe_ops.def", o.name, o.name)
		}
		delete(probe, o.name)
	}
	for name := range probe {
		t.Errorf("test/probe/probe_ops.def lists %q but harness/oracle registers no such op", name)
	}
}

func probeOpNames(def string) (map[string]bool, error) {
	comments := regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	rows := regexp.MustCompile(`^OP\s*\(\s*([A-Za-z_]\w*)\s*\)$`)
	def = comments.ReplaceAllStringFunc(def, func(comment string) string {
		return " " + strings.Repeat("\n", strings.Count(comment, "\n"))
	})
	probe := map[string]bool{}
	for i, line := range strings.Split(def, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := rows.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("test/probe/probe_ops.def:%d: expected OP(name), got %q", i+1, line)
		}
		probe[m[1]] = true
	}
	return probe, nil
}

func TestProbeOpNames(t *testing.T) {
	for _, tc := range []struct {
		name, def string
		wantErr   bool
	}{
		{name: "plain", def: "OP(extra)\n"},
		{name: "whitespace", def: "OP(extra)  \t\n"},
		{name: "block comment", def: "OP(extra) /* note */\n"},
		{name: "line comment", def: "OP(extra) // note\n"},
		{name: "multiline comment", def: "/* comment\nOP(ignored)\n*/\nOP(extra)\n"},
		{name: "unknown line", def: "OP(extra)\nUNKNOWN(other)\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := probeOpNames(tc.def)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("accepted unrecognized line in %q", tc.def)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, map[string]bool{"extra": true}) {
				t.Fatalf("got %v, %v, want OP(extra)", got, err)
			}
		})
	}
}

// TestLimitsMatchC keeps the bounds the generators aim their edge cases at equal to the C
// limits, so a changed limit fails here by name instead of as a random case's mismatch.
func TestLimitsMatchC(t *testing.T) {
	for _, tc := range []struct {
		header, name string
		ours         int
	}{
		{"src/tka/tka.h", "TKA_MAX_KEYS", tkaMaxKeys},
		{"src/tka/tka.h", "TKA_META_ARENA", tkaMetaArena},
		{"src/tka/tka.h", "TKA_AUM_MAX", tkaAUMMax},
		{"src/tka/tka.h", "TKA_MAX_SIGS", tkaMaxSigs},
		{"src/proto/disco.h", "DISCO_MAX_ENDPOINTS", discoMaxEndpoints},
	} {
		text, err := os.ReadFile("../../" + tc.header)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`(?m)^#define ` + tc.name + ` (\d+)$`).FindSubmatch(text)
		if m == nil {
			t.Errorf("%s defines no numeric %s", tc.header, tc.name)
			continue
		}
		if c, _ := strconv.Atoi(string(m[1])); c != tc.ours {
			t.Errorf("%s is %d in %s but %d in harness/oracle: update the oracle's constant", tc.name, c, tc.header, tc.ours)
		}
	}
}

func TestOracleFieldsRejectUndeclaredKeys(t *testing.T) {
	input := fields{values: fieldValues{fieldHex: ""}}.withKeys("echo request", []fieldName{fieldHex})
	if input.get(fieldHex) != "" {
		t.Fatal("empty hex value changed")
	}
	for _, tc := range []struct {
		name string
		run  func()
	}{
		{"read", func() { input.get("hexx") }},
		{"write", func() { input.set("hexx", "") }},
		{"literal", func() {
			f := fields{values: fieldValues{"hexx": ""}}
			f.withKeys("echo request", []fieldName{fieldHex}).checkWrites()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer expectOraclePanic(t, `echo request uses undeclared oracle field "hexx"`)
			tc.run()
		})
	}
}

func TestOracleDuplicateNamesReportBothSites(t *testing.T) {
	defer expectOraclePanic(t, `oracle operation "echo" registered at both fuzz.go:`, " and fuzz_test.go:")
	registerOp(oracleOp{name: "echo"})
}

func expectOraclePanic(t *testing.T, parts ...string) {
	t.Helper()
	message := fmt.Sprint(recover())
	for _, part := range parts {
		if !strings.Contains(message, part) {
			t.Errorf("panic %q does not contain %q", message, part)
		}
	}
}
