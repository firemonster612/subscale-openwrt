// Compare the complete pinned CLI frame, preserving stdout, stderr and exit codes.

package scenario

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"subscale/harness/sys"
)

func init() { register(scenarioDef{name: "cli-docs", nodes: 1, run: idleRun(cliDocs), line: rawLine}) }

// rawLine records the CLI's own text, so the docs compare unnormalized.
func rawLine(_, raw string, _ func(string) string) (string, bool) { return raw, true }

func cliDocs(r scenarioRun) error {
	n := r.nodes[0]
	data, err := os.ReadFile(sys.RepoFile("docs/cli-reference.json"))
	if err != nil {
		return err
	}
	var catalogue struct{ Commands []struct{ Path string } }
	if err := json.Unmarshal(data, &catalogue); err != nil {
		return err
	}
	cases := [][]string{{}, {"--json-docs"}, {"--help"}, {"-h"}, {"help"}, {"--version"}, {"-V"},
		{"licenses"}, {"licenses", "extra"}, {"version"}, {"version", "--json"}, {"version", "--daemon"},
		{"version", "--json", "--daemon"}, {"version", "--track=ignored"}, {"version", "extra"},
		{"VERSION", "--json"}, {"EXIT-NODE", "LIST", "--help"}, {"locK", "ſtatuſ", "--help"},
		{"version", "--json=false", "--json=false"}, {"version", "--json", "--json=false"},
		{"missing-command"}, {"--bad"}, {"--socket"}, {"--json-docs=no"}, {"--json-docs", "--json-docs"},
		{"status", "--json=tskey-fake-example"}, {"status", "--bad"}, {"status", "--json=bad"}, {"status", "--json", "--json"},
		{"status", "--listen"}, {"status", "--listen=a", "--listen=b"}, {"status", "---bad"},
		{"dns"}, {"dns", "missing"}, {"configure"}, {"configure", "missing"}, {"configure", "jetkvm"},
		{"completion"}, {"completion", "missing"}, {"completion", "bash", "--bad"},
		{"completion", "fish", "--flags=bad"}, {"completion", "zsh", "--flags", "--flags"},
		{"debug", "watch-ipn", "--count=bad"}, {"ping", "--timeout=bad"}, {"ping", "--c=bad"},
		{"status", "--authkey=tskey-fake-example"}, {"up", "-posture-checking=bad"},
		{"up", "-h"}, {"status", "-h"}, {"debug", "-h"}, {"completion", "bash", "-h"}}
	for _, value := range []string{"9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809", "18446744073709551616"} {
		cases = append(cases, []string{"ping", "--c=" + value, "--help"})
	}
	for _, value := range []string{"1_000", "0o10", "0b10", "+0x_10", "-0O1_0", "0_7", "0x", "_1", "1__0", "0b_", "08", "1_"} {
		cases = append(cases, []string{"ping", "--c=" + value, "--help"})
	}
	for _, c := range []struct {
		path, flag string
		values     []string
	}{
		{"lock status", "json", []string{"2", "0", "-1", "+0x_10", "false", "bad", "9223372036854775808"}},
		{"lock log", "json", []string{"0", "TRUE", "1__0"}},
		{"up", "host-routes", []string{"true", "false", "1", "TRUE", "bad"}},
		{"login", "host-routes", []string{"false"}},
		{"serve", "bg", []string{"true", "bad"}},
		{"funnel", "bg", []string{"false", "default"}},
		{"file get", "conflict", []string{"", "skip", "OVERWRITE", "Rename", "garbage"}},
		{"routecheck", "format", []string{"json-line", "anything"}},
		{"routecheck", "json", []string{"true", "2", "bad"}},
	} {
		for _, value := range c.values {
			cases = append(cases, append(strings.Fields(c.path), "--"+c.flag+"="+value, "--help"))
		}
	}
	for _, c := range catalogue.Commands {
		args := strings.Fields(c.Path)[1:]
		cases = append(cases, append(append([]string{}, args...), "--help"))
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		for _, flags := range [][]string{{}, {"--descs=false"}, {"--flags=false"}, {"--descs=false", "--flags=false"}} {
			cases = append(cases, append([]string{"completion", shell}, flags...))
		}
	}
	for _, args := range cases {
		stdout, stderr, code, err := n.cli(r.ctx, args...)
		if err != nil {
			return err
		}
		r.record("cli.docs", cliResult{Args: args, Stdout: stdout, Stderr: stderr, Exit: code})
	}
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE"} {
		code, body, err := n.localAPIRequest(r.ctx, method, "/", "")
		if err != nil {
			return err
		}
		r.record("localapi.root", localAPIStatus{Method: method, Status: code, Body: body})
	}
	for _, path := range []string{"/localapi/v0//", "/localapi/v0/"} {
		code, body, err := n.localAPIRequest(r.ctx, "GET", path, "")
		if err != nil {
			return err
		}
		r.record("localapi.root-boundary", localAPIStatus{Path: path, Status: code, Body: body})
	}
	for _, size := range []int{100, 127} {
		if err := cliVersionEscaped(r, n, strings.Repeat("<", size)); err != nil {
			return err
		}
	}

	return nil
}

// Use the reviewer's Unix-socket response to exercise escaping at the CLI boundary.
func cliVersionEscaped(r scenarioRun, n *node, version string) error {
	mock := *n
	mock.dir = filepath.Join(n.dir, "version-mock")
	if err := os.MkdirAll(mock.dir, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(mock.dir)
	if err := os.Symlink(filepath.Join(n.dir, "tailscale"), filepath.Join(mock.dir, "tailscale")); err != nil {
		return err
	}
	listener, err := net.Listen("unix", mock.socket())
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"Version": version})
	})}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	stdout, stderr, code, err := mock.cli(r.ctx, "version", "--daemon", "--json")
	if err != nil {
		return err
	}
	r.record("cli.version-escaped", map[string]any{"version": version, "stdout": stdout, "stderr": stderr, "exit": code})
	return nil
}
