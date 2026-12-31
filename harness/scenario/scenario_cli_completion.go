// Compare the shell callback at the CLI boundary, with and without a daemon.

package scenario

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{
		name: "cli-completion", nodes: 2, beforeUp: offlineCompletions,
		line: func(key, raw string, _ func(string) string) (string, bool) {
			return raw, strings.HasPrefix(key, "completion.")
		},
		upArgs: func(_ *scenarioRun, n *node) ([]string, error) {
			if n.index == 1 {
				return []string{"--advertise-exit-node"}, nil
			}
			return nil, nil
		},
		run: bodyRun(liveCompletions),
	})
}

func offlineCompletions(r scenarioRun) error {
	data, err := os.ReadFile(sys.RepoFile("docs/cli-reference.json"))
	if err != nil {
		return err
	}
	var catalogue struct {
		Commands []struct {
			Path  string
			Flags []struct{ Name string }
		}
	}
	if err := json.Unmarshal(data, &catalogue); err != nil {
		return err
	}
	cases := [][]string{
		{}, {"--"}, {"--", "-"}, {"--", "missing", ""}, {"--", "dns", "missing", "-"},
		{"--", "PING", "--c", "3", "peer", ""}, {"--", "ping", "--verbose=false", "--verbose", ""},
		{"--", "ping", "--help=true", ""}, {"--", "ping", "--missing=1", ""},
		{"--", "completion", "--help=true", ""}, {"--", "completion", "bash", "--missing=1", ""},
		{"--", "serve", "reset", "--help=true", ""}, {"--", "ip", "--missing=1", ""},
		{"--", "ping", "--missing", ""}, {"--", "ping", "--", "--missing=1", ""},
		{"--", "--socket=duplicate", ""}, {"--descs=false", "--", "completion", "__complete", "--descs", ""},
		{"--", "set", "--exit-node", "partial"}, {"--", "switch", "partial"}, {"--", "nc", "host", ""},
		{"--", "file", "get", "-conflict", "o"}, {"--", "file", "get", "--conflict=R"},
		{"--", "file", "get", "--conflict=SKİP", ""}, {"--", "file", "get", "--conflict=x\"y", ""},
		{"--", "serve", "/some/file"}, {"--", "serve", "--service=wrong", ""},
		{"--", "serve", "--service=svc:valid", ""}, {"--", "serve", "--accept-app-caps=bad", ""},
		{"--", "serve", "--accept-app-caps= a.example/名前 ,réseau.example/½//", ""}, {"--", "up", "--authkey"}, {"--", "up", "-posture-checking="},
		{"--", "status", "--json=T"}, {"--", "status", "--json=F"}, {"--", "status", "--json=1"},
		{"--flags=false", "--", ""}, {"--flags=false", "--", "-"},
		{"--descs=false", "--", "completion", ""}, {"--descs=false", "--", "debug", "--"},
	}
	for _, c := range catalogue.Commands {
		path := strings.Fields(c.Path)[1:]
		prefix := append([]string{"--"}, path...)
		cases = append(cases, slices.Concat(prefix, []string{""}), slices.Concat(prefix, []string{"--"}))
		if len(path) != 0 {
			last := path[len(path)-1]
			cases = append(cases, slices.Concat(prefix[:len(prefix)-1], []string{last[:(len(last)+1)/2]}))
		}
		for _, f := range c.Flags {
			partial := f.Name[:(len(f.Name)+1)/2]
			cases = append(cases, slices.Concat(prefix, []string{"-" + partial}),
				slices.Concat(prefix, []string{"--" + f.Name + "="}),
				slices.Concat(prefix, []string{"-" + f.Name, ""}))
		}
	}
	binary := filepath.Join(r.nodes[0].dir, "tailscale")
	socket := filepath.Join(r.nodes[0].dir, "offline.sock")
	results := make([]cliResult, len(cases))
	errs := make([]error, len(cases))
	var group sync.WaitGroup
	const workers = 4
	for worker := range workers {
		group.Go(func() {
			for i := worker; i < len(cases); i += workers {
				args := slices.Concat([]string{"--socket=" + socket, "completion", "__complete"}, cases[i])
				cmd := exec.CommandContext(r.ctx, binary, args...)
				cmd.Env = append(cmd.Environ(), "GOMAXPROCS=2")
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				stdout, err := cmd.Output()
				code, err := processExitCode(err)
				errs[i] = err
				results[i] = cliResult{Args: cases[i], Exit: code, Stdout: string(stdout),
					Stderr: strings.ReplaceAll(stderr.String(), socket, "<offline>")}
			}
		})
	}
	group.Wait()
	for i, result := range results {
		if errs[i] != nil {
			return errs[i]
		}
		r.record("completion.offline", result)
	}
	return nil
}

func liveCompletions(r scenarioRun) error {
	n, peer := r.nodes[0], r.nodes[1]
	if err := approveExitNode(r.ctx, r.t, n, peer); err != nil {
		return err
	}
	_, stderr, code, err := n.cli(r.ctx, "set", "--nickname=completion-account")
	if err != nil || code != 0 {
		return fail("set completion profile nickname: %d %q %v", code, stderr, err)
	}
	profiles, err := profileList(r.ctx, n)
	if err != nil || len(profiles) != 1 || profiles[0].Name != "completion-account" {
		return fail("completion profile fixture: %v, %v", profiles, err)
	}
	id := string(profiles[0].ID)
	for _, words := range [][]string{
		{"--", "ping", ""}, {"--", "ping", "--c", "1", "partial"},
		{"--", "nc", "partial"}, {"--", "nc", "host", ""},
		{"--", "set", "--exit-node=partial"}, {"--", "set", "-exit-node", ""},
		{"--", "switch", ""}, {"--", "switch", "partial"}, {"--descs=false", "--", "switch", ""},
	} {
		out, stderr, code, err := n.cli(r.ctx, slices.Concat([]string{"completion", "__complete"}, words)...)
		if err != nil {
			return err
		}
		if code != 0 {
			return fail("live completion %q: exit %d: %s%s", words, code, out, stderr)
		}
		if slices.Contains(words, "switch") {
			out = strings.ReplaceAll(out, "id: "+id+",", "id: PROFILE_ID,")
			out = strings.ReplaceAll(out, "\n"+id, "\nPROFILE_ID")
			if strings.HasPrefix(out, id) {
				out = "PROFILE_ID" + out[len(id):]
			}
		}
		r.record("completion.live", cliResult{Args: words, Exit: code, Stderr: stderr, Stdout: out})
	}
	return nil
}
