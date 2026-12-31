// Normalize CLI observations before recording them in the transcript.

package scenario

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

func (r scenarioRun) observe(n *node, args ...string) (string, int, error) {
	return observeCommand(r, n, fmt.Sprintf("node%d.cli", n.index), args)
}

func observeCommand(r scenarioRun, n *node, label string, args []string) (string, int, error) {
	def := r.def
	stdout, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return stdout, code, err
	}
	normalized := strings.TrimSpace(stdout)
	if code == 0 && args[0] == "status" && len(args) > 1 && args[1] == "--json" {
		view := stableStatus
		if def.statusView != nil {
			view = def.statusView
		}
		normalized, err = view(stdout)
		if err != nil {
			return stdout, code, fail("node%d invalid status JSON: %v", n.index, err)
		}
	}
	if args[0] == "ping" {
		if writeErr := os.WriteFile(filepath.Join(n.dir, "ping.txt"), []byte(stdout), 0o644); writeErr != nil {
			return stdout, code, writeErr
		}
		view := stablePing
		if def.pingView != nil {
			view = def.pingView
		}
		normalized = view(stdout, code)
	}
	r.record(label, cliResult{
		Args: n.cliArgs(args...),
		Exit: code, Stdout: normalized, Stderr: strings.TrimSpace(stderr),
	})
	return stdout, code, nil
}

// pingText keeps names, PeerAPI ports, protocol, line count and errors of a
// ping. The winning direct/DERP race and latency vary between runs.
func pingText(stdout string, _ int) string {
	return stablePingText(stdout, false)
}

// pingTextDERP is pingText for nodes that can only meet over DERP.
func pingTextDERP(stdout string, _ int) string {
	return stablePingText(stdout, true)
}

var infoPorts = regexp.MustCompile(`("(?:STUNPort|DERPPort)":\s*)[0-9]+`)

func recordCLI(r scenarioRun, n *node, args ...string) error {
	out, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	if len(args) == 2 && (args[0] == "funnel" || args[0] == "serve") && args[1] == "status" {
		out = sortFunnelOn(out)
	}
	r.record(fmt.Sprintf("node%d.info-cli", n.index), cliResult{
		Args: args, Exit: code, Stdout: out, Stderr: stderr,
	})
	return nil
}

type fullCLIResult struct {
	cliResult
	dynamicCreated bool
}

var jsonStatusTime = regexp.MustCompile(`("(Created|LastSeen|LastWrite|LastHandshake|KeyExpiry)":\s*")([^"]+)(")`)

func (r fullCLIResult) normalize(n *normalizer) string {
	r.Stdout = jsonStatusTime.ReplaceAllStringFunc(r.Stdout, func(s string) string {
		p := jsonStatusTime.FindStringSubmatch(s)
		if p[3] == "0001-01-01T00:00:00Z" || (p[2] == "Created" && !r.dynamicCreated) {
			return s
		}
		return p[1] + "<time>" + p[4]
	})
	r.Stdout = port.ReplaceAllString(r.Stdout, "$1:<port>")
	return n.identities(jsonText(r.cliResult))
}

func recordFullCLI(r scenarioRun, n *node, dynamicCreated bool, args ...string) error {
	out, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	if code != 0 || !json.Valid([]byte(out)) {
		return fail("node%d %v: exit %d, stdout %q, stderr %q", n.index, args, code, out, stderr)
	}
	r.record(fmt.Sprintf("node%d.full-cli", n.index), fullCLIResult{
		cliResult: cliResult{Args: args, Exit: code, Stdout: out, Stderr: stderr}, dynamicCreated: dynamicCreated,
	})
	return nil
}

func recordAPI(r scenarioRun, n *node, method, path, body string) error {
	code, out, err := n.localAPIRequest(r.ctx, method, "/localapi/v0/"+path, body)
	if err != nil {
		return err
	}
	// Keep the actual body string: indentation, field order and final newlines count.
	out = infoPorts.ReplaceAllString(out, "${1}12345")
	r.record(fmt.Sprintf("node%d.info-api", n.index), localAPIStatus{
		Method: method, Path: path, Status: code, Body: out,
	})
	return nil
}

// sortFunnelOn orders the "# Funnel on:" list in serve/funnel status text. The
// reference prints it from a Go map, so its order changes between runs.
func sortFunnelOn(out string) string {
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		if lines[i] != "# Funnel on:" {
			continue
		}
		j := i + 1
		for j < len(lines) && strings.HasPrefix(lines[j], "#     - ") {
			j++
		}
		sort.Strings(lines[i+1 : j])
		i = j
	}
	return strings.Join(lines, "\n")
}
