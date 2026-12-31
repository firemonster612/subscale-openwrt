// Tailnet lock's commands: `lock`, `lock status` and `lock log`, text and JSON, on every
// node at each stage of a lock's life (lock_write_steps.go): unlocked, initialized by
// node0, after keys are added and removed with and without re-signing, until node2 is
// locked out and finally disables lock for itself. The LocalAPI routes the commands use get
// rows of their own, and `lock log` one under a terminal for its colour.

package scenario

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "lock-cli", nodes: 3, matrix: matrixSubsets, cross: crossEvery, setup: func(r *scenarioRun) error {
		r.nodeEnv = append(r.nodeEnv, "TS_DEBUG_LOG_RATE=all", "TS_LOG_VERBOSITY=1")
		return nil
	}, run: bodyRun(lockCLI)})
}

// lockReadPaths are the LocalAPI routes the read commands use; localapi-permissions and
// localapi-head check them with the other routes.
var lockReadPaths = []string{"tka/status", "tka/log"}

var lockReadCommands = [][]string{
	{"lock"},
	{"lock", "status"},
	{"lock", "status", "--json"},
	{"lock", "log"},
	{"lock", "log", "--json"},
}

// lockNormalizer replaces what is random per run: node and lock keys (hex), AUM hashes
// (base32), signatures and raw AUMs (base64), recovery AUMs (upper-case hex), disablement values (hex), state IDs, the
// [32]byte head and hashes LocalAPI writes as numbers, and a node key's short form. Each
// key and hash gets a number by first appearance, so equal values stay equal. Terminal
// colour codes become <SGR n>. A deeplink url.Parse rejects reads <malformed URL>: ours
// answers those with one text of its own.
type lockNormalizer struct{ labeller }

var (
	lockKey        = regexp.MustCompile(`(tlpub|nlpub|nodekey):([0-9a-f]+)\b`)
	lockSGR        = regexp.MustCompile("\x1b\\[([0-9;]*)m")
	lockLongBlob   = regexp.MustCompile(`"[A-Za-z0-9+/_-]{56,}={0,2}"`)
	lockHash       = regexp.MustCompile(`\b[A-Z2-7]{52}\b`)
	lockShortBlob  = regexp.MustCompile(`"[A-Za-z0-9+/_-]{20,55}={0,2}"`)
	lockDisable    = regexp.MustCompile(`( - )[0-9a-f]{64}\b`)
	lockStateID    = regexp.MustCompile(`("(?:State|StateID|StateID1|StateID2)": ?)\d+`)
	lockByteArray  = regexp.MustCompile(`"(Head|Hash)": \[[\s\d,]*\]`)
	lockArrayDigit = regexp.MustCompile(`\d+`)
	lockShortKey   = regexp.MustCompile(`(Pubkey: )\[[A-Za-z0-9+/]{5}\]`)
	lockSecret     = regexp.MustCompile(`(disablement-secret:)[0-9A-F]{64}\b`)
	lockBareKey    = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	lockBadURL     = regexp.MustCompile(`("Error": )"(parse \\"[^\n]*|invalid deeplink URL)"`)
)

func (l *lockNormalizer) text(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = lockKey.ReplaceAllStringFunc(s, func(m string) string {
		parts := lockKey.FindStringSubmatch(m)
		kind := "lockkey"
		if parts[1] == "nodekey" {
			kind = "nodekey"
		}
		return parts[1] + ":<" + l.label(kind, parts[2]) + ">"
	})
	s = lockSGR.ReplaceAllString(s, "<SGR $1>")
	s = lockBadURL.ReplaceAllString(s, `${1}"<malformed URL>"`)
	s = lockAUMHex.ReplaceAllStringFunc(s, func(m string) string { return "<" + l.label("aumhex", m) + ">" })
	s = lockLongBlob.ReplaceAllString(s, `"<base64>"`)
	s = lockHash.ReplaceAllStringFunc(s, func(m string) string { return "<" + l.label("aum", m) + ">" })
	s = lockShortBlob.ReplaceAllString(s, `"<base64>"`)
	s = lockDisable.ReplaceAllString(s, "${1}<disablement>")
	s = lockSecret.ReplaceAllString(s, "${1}<secret>")
	s = lockBareKey.ReplaceAllStringFunc(s, func(m string) string { return "<" + l.label("lockkey", m) + ">" })
	s = lockStateID.ReplaceAllString(s, "${1}<id>")
	s = lockByteArray.ReplaceAllStringFunc(s, func(m string) string {
		return lockArrayDigit.ReplaceAllString(m, "N")
	})
	return lockShortKey.ReplaceAllString(s, "${1}[<short>]")
}

// observe runs the CLI on n and records its normalized output.
func (l *lockNormalizer) observe(r scenarioRun, n *node, args ...string) error {
	stdout, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	stdout = strings.ReplaceAll(stdout, n.dir, "<node dir>")
	r.record(fmt.Sprintf("node%d.cli", n.index), lockCLIResult{
		Args: l.text(strings.Join(args, " ")), Exit: code, Stdout: l.text(stdout),
		Stderr: l.text(strings.TrimSpace(stderr)),
	})
	return nil
}

// observeTTY runs the CLI on n with stdout on a terminal, through script(1).
func (l *lockNormalizer) observeTTY(r scenarioRun, n *node, args ...string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	command := strings.Join(n.cliArgv(args...), " ")
	out, err := sys.InNetns(ctx, n.netns(), "script", "-qec", command, "/dev/null").Output()
	code, err := processExitCode(err)
	if err != nil {
		return fmt.Errorf("node%d %s under a terminal: %v", n.index, command, err)
	}
	r.record(fmt.Sprintf("node%d.tty", n.index), map[string]any{"args": args, "exit": code,
		"output": l.text(string(out))})
	return nil
}

// localAPI records one LocalAPI request's status and body.
func (l *lockNormalizer) localAPI(r scenarioRun, n *node, method, path string) error {
	status, body, err := n.localAPIRequest(r.ctx, method, path, "")
	if err != nil {
		return err
	}
	r.record(fmt.Sprintf("node%d.localapi", n.index), map[string]any{
		"request": method + " " + path, "status": status, "body": l.text(body),
	})
	return nil
}

func (l *lockNormalizer) stage(r scenarioRun, stage string) error {
	r.record("stage", stage)
	for _, n := range r.nodes {
		for _, args := range lockReadCommands {
			if err := l.observe(r, n, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

func lockCLI(r scenarioRun) error {
	l := &lockNormalizer{}
	node0 := r.nodes[0]
	if err := l.stage(r, "unlocked"); err != nil {
		return err
	}
	for _, args := range [][]string{{"lock", "status", "extra"}, {"lock", "bogus"}, {"lock", "--json"}} {
		if err := l.observe(r, node0, args...); err != nil {
			return err
		}
	}
	for _, req := range [][2]string{{"POST", "tka/status"}, {"GET", "tka/status"}, {"POST", "tka/log"},
		{"GET", "tka/log?limit=abc"}, {"GET", "tka/log?limit=99999999999999999999"}, {"GET", "tka/log"}} {
		if err := l.localAPI(r, node0, req[0], "/localapi/v0/"+req[1]); err != nil {
			return err
		}
	}
	ids, err := lockIdentities(r)
	if err != nil {
		return err
	}
	for _, step := range []func(scenarioRun, *lockNormalizer, lockIDs) error{
		lockRefused, lockInit, lockSignAdd, lockRemove} {
		if err := step(r, l, ids); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"lock", "status", "--json=2"}, {"lock", "status", "--json=false"},
		{"lock", "log", "--limit", "0"}, {"lock", "log", "--json=0"}, {"lock", "log", "--limit", "1"},
		{"lock", "log", "--limit", "5"}} {
		if err := l.observe(r, node0, args...); err != nil {
			return err
		}
	}
	for _, path := range []string{"tka/status", "tka/log", "tka/log?limit=0", "tka/log?limit=-1", "tka/log?limit=1"} {
		if err := l.localAPI(r, node0, "GET", "/localapi/v0/"+path); err != nil {
			return err
		}
	}
	if err := l.observeTTY(r, node0, "lock", "log"); err != nil {
		return err
	}
	return lockLocalDisable(r, l, ids)
}
