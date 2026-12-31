// Exercise exit-node selection, remembered toggles, and automatic selection.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

type exitCLIResult struct {
	Code   int    `json:"code"`
	Output string `json:"out"`
	Stderr string `json:"stderr"`
}

func exitNodeCommands(r scenarioRun) error {
	a := r.nodes[0]
	// Exactly one eligible peer removes latency and random tie breaking from both implementations.
	exitKey, err := r.t.registeredNodeKey(r.nodes[1])
	if err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(exitKey, tailcfg.NodeCapMap{"suggest-exit-node": {}})
	waitCtx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		code, body, err := a.localAPIRequest(waitCtx, "GET", "/localapi/v0/suggest-exit-node", "")
		return code == 200 && strings.Contains(body, `"Name":"node1`), err
	}); err != nil {
		return fmt.Errorf("wait for exit suggestion: %w", err)
	}
	for _, args := range [][]string{{"exit-node", "list"}, {"exit-node", "list", "--filter=Sweden"}, {"exit-node", "suggest"},
		{"exit-node", "suggest", "--force-probe"}, {"exit-node", "suggest", "--force-probe=false"}} {
		out, stderr, code, err := a.cli(r.ctx, args...)
		if err != nil {
			return err
		}
		r.record("exit.commands", map[string]any{"args": args, "out": out, "stderr": stderr, "code": code})
	}
	if err := recordCLI(r, a, "debug", "watch-ipn", "--initial-suggested-exit-node", "--count=1"); err != nil {
		return err
	}
	for _, method := range []string{"GET", "POST"} {
		code, body, err := a.localAPIRequest(r.ctx, method, "/localapi/v0/suggest-exit-node", "")
		if err != nil {
			return err
		}
		r.record("exit.suggest-"+method, map[string]any{"code": code, "body": json.RawMessage(body)})
	}
	for _, value := range []string{"false", "true", "true", "false", "invalid", "true"} {
		code, body, err := a.localAPIRequest(r.ctx, "POST", "/localapi/v0/set-use-exit-node-enabled?enabled="+value, "")
		if err != nil {
			return err
		}
		var p struct {
			ExitNodeID, AutoExitNode, InternalExitNodePrior string
			Config                                          struct{ PrivateNodeKey string }
		}
		if code == 200 {
			if err := json.Unmarshal([]byte(body), &p); err != nil {
				return err
			}
			// Only a toggle that changes the prefs strips the private keys.
			stripped := strings.Trim(strings.TrimPrefix(p.Config.PrivateNodeKey, "privkey:"), "0") == ""
			r.record("exit.toggle-"+value, map[string]any{"ExitNodeID": p.ExitNodeID, "AutoExitNode": p.AutoExitNode,
				"InternalExitNodePrior": p.InternalExitNodePrior, "KeysStripped": stripped})
		} else {
			r.record("exit.toggle-"+value, localAPICode{Code: code, Body: body})
		}
	}
	st, err := r.nodes[1].status(r.ctx)
	if err != nil {
		return err
	}
	for _, arg := range []string{"auto:any", "node1", st.Self.DNSName, strings.TrimSuffix(st.Self.DNSName, "."), st.Self.TailscaleIPs[0]} {
		out, stderr, code, err := a.cli(r.ctx, "set", "--exit-node="+arg)
		if err != nil {
			return err
		}
		r.record("exit.set-"+arg, exitCLIResult{Output: out, Stderr: stderr, Code: code})
		prefs, err := a.localAPI(r.ctx, "/localapi/v0/prefs")
		if err != nil {
			return err
		}
		var p struct{ ExitNodeID, AutoExitNode string }
		if err := json.Unmarshal([]byte(prefs), &p); err != nil {
			return err
		}
		r.record("exit.prefs-"+arg, p)
		if arg == "auto:any" {
			for _, enabled := range []string{"false", "true"} {
				code, _, err := a.localAPIRequest(r.ctx, "POST", "/localapi/v0/set-use-exit-node-enabled?enabled="+enabled, "")
				if err != nil || code != 200 {
					return fmt.Errorf("auto toggle %s: %d %v", enabled, code, err)
				}
			}
		}
	}
	return exitNodeLocationLists(r, a)
}
