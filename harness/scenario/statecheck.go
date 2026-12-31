// State file interoperability: one node directory passes from the reference
// daemon to ours and back. The round trip proves the format through what each
// daemon reports over LocalAPI and what control sees.

package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func init() { command.Register("statecheck", statecheck) }

func statecheck(ctx context.Context, _ []string) (result error) {
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	fmt.Printf("artifacts: %s\n", dir)
	t, err := newTopology(ctx, 1)
	if err != nil {
		return err
	}
	defer t.close()
	var n *node

	// The reference logs in and writes its state file.
	if n, err = startNode(ctx, 0, refPair, dir); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stopNodes([]*node{n}, dir)) }()
	up := n.upArgs(t.url, 20*time.Second)
	if err := statecheckCLI(ctx, n, up...); err != nil {
		return err
	}
	st, err := n.status(ctx)
	if err != nil {
		return err
	}
	key := st.Self.PublicKey
	refPrefs, err := n.localAPI(ctx, "/localapi/v0/prefs")
	if err != nil {
		return err
	}

	// Ours loads it: same prefs, a node key, and our CLI's down rewrites the file.
	n.stop()
	statePath := filepath.Join(n.dir, "state")
	stored, err := injectUnknownStateFields(statePath)
	if err != nil {
		return err
	}
	if err := n.restart(ctx, oursPair); err != nil {
		return err
	}
	ourPrefs, err := n.localAPI(ctx, "/localapi/v0/prefs")
	if err != nil {
		return err
	}
	if ourPrefs != refPrefs {
		return fmt.Errorf("ours loaded different prefs:\n%s\nreference:\n%s", ourPrefs, refPrefs)
	}
	if st, err = n.status(ctx); err != nil || !st.HaveNodeKey {
		return fmt.Errorf("ours did not load the node key: %+v %v", st, err)
	}
	if err := statecheckCLI(ctx, n, "down"); err != nil {
		return err
	}
	if err := checkUnknownStateFields(statePath, stored); err != nil {
		return err
	}
	if downPrefs, err := n.localAPI(ctx, "/localapi/v0/prefs"); err != nil ||
		downPrefs != strings.Replace(refPrefs, `"WantRunning": true`, `"WantRunning": false`, 1) {
		return fmt.Errorf("ours after down: %v\n%s", err, downPrefs)
	}

	// The reference loads ours: stopped as down left it, then up again with the same key and node.
	if err := reopenStateInReference(ctx, n, up, key); err != nil {
		return err
	}
	if nodes := len(t.control.AllNodes()); nodes != 1 {
		return fmt.Errorf("control has %d nodes after the round trip, want 1", nodes)
	}
	fmt.Println("PASS: reference state loads in ours with identical prefs and node key; ours' rewrite loads in the reference with the same node")
	if err := n.restart(ctx, oursPair); err != nil {
		return err
	}
	if err := checkIPNMaps(ctx, t, n); err != nil {
		return err
	}
	if err := checkIPNAuthKey(ctx, n); err != nil {
		return err
	}
	report, memoryErr := n.takeMemorySample()
	if memoryErr != nil {
		memoryErr = fail("node%d RSS: %v", n.index, memoryErr)
	}
	return errors.Join(memoryErr, os.WriteFile(filepath.Join(n.dir, "large-netmap-rss.txt"), []byte(report), 0o644))
}

func statecheckCLI(ctx context.Context, n *node, args ...string) error {
	if err := n.ready(ctx); err != nil {
		return err
	}
	stdout, _, code, err := n.cli(ctx, args...)
	if err == nil && code != 0 {
		err = fmt.Errorf("%s: tailscale %s exited %d: %s", n.impl, args[0], code, stdout)
	}
	return err
}

func injectUnknownStateFields(statePath string) (map[string][]byte, error) {
	stateData, err := os.ReadFile(statePath)
	if err != nil {
		return nil, err
	}
	var stored map[string][]byte
	if err := json.Unmarshal(stateData, &stored); err != nil {
		return nil, err
	}
	profile := string(stored["_current-profile"])
	// Include nested prefs objects and the profile manager's own JSON.
	for _, stateKey := range []string{profile, "_profiles"} {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(stored[stateKey], &obj); err != nil {
			return nil, err
		}
		var profiles map[string]json.RawMessage
		if stateKey == "_profiles" {
			profiles = obj
			obj = nil
			if err := json.Unmarshal(profiles[strings.TrimPrefix(profile, "profile-")], &obj); err != nil {
				return nil, err
			}
		}
		obj["FutureOne"] = json.RawMessage(`{"nested":[1,{"escaped":"a\\\"b"}],"bool":true}`)
		obj["FutureTwo"] = json.RawMessage(`["second",null,17]`)
		if stateKey == profile {
			var config map[string]json.RawMessage
			if err := json.Unmarshal(obj["Config"], &config); err != nil {
				return nil, err
			}
			config["FutureConfig"] = json.RawMessage(`{"key":"preserved"}`)
			obj["Config"], err = json.Marshal(config)
			if err != nil {
				return nil, err
			}
		}
		stored[stateKey], err = json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		if profiles != nil {
			profiles[strings.TrimPrefix(profile, "profile-")] = stored[stateKey]
			stored[stateKey], err = json.Marshal(profiles)
			if err != nil {
				return nil, err
			}
		}
	}
	stateData, err = json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(statePath, stateData, 0600); err != nil {
		return nil, err
	}
	return stored, nil
}

func checkUnknownStateFields(statePath string, stored map[string][]byte) error {
	profile := string(stored["_current-profile"])
	updatedData, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var updated map[string][]byte
	if err := json.Unmarshal(updatedData, &updated); err != nil {
		return err
	}
	for _, stateKey := range []string{profile, "_profiles"} {
		var before, after map[string]json.RawMessage
		if err := json.Unmarshal(stored[stateKey], &before); err != nil {
			return err
		}
		if err := json.Unmarshal(updated[stateKey], &after); err != nil {
			return err
		}
		if stateKey == "_profiles" {
			id := strings.TrimPrefix(profile, "profile-")
			if err := json.Unmarshal(before[id], &before); err != nil {
				return err
			}
			if err := json.Unmarshal(after[id], &after); err != nil {
				return err
			}
		}
		for _, field := range []string{"FutureOne", "FutureTwo"} {
			if string(before[field]) != string(after[field]) {
				return fmt.Errorf("%s lost unknown field %s", stateKey, field)
			}
		}
		if strings.Index(string(updated[stateKey]), `"FutureOne"`) > strings.Index(string(updated[stateKey]), `"FutureTwo"`) {
			return fmt.Errorf("unknown fields reordered")
		}
		if stateKey == profile && !strings.Contains(string(updated[stateKey]), `"FutureConfig":{"key":"preserved"}`) {
			return fmt.Errorf("lost nested unknown prefs")
		}
	}
	return nil
}

func reopenStateInReference(ctx context.Context, n *node, up []string, wantKey string) error {
	if err := n.restart(ctx, refPair); err != nil {
		return err
	}
	st, err := n.status(ctx)
	if err != nil || st.BackendState != "Stopped" {
		return fmt.Errorf("reference after ours wrote the state: %+v %v", st, err)
	}
	if err := statecheckCLI(ctx, n, up...); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = sys.WaitForDelay(wait, func() (bool, error) {
		var statusErr error
		st, statusErr = n.status(ctx)
		return st.BackendState == "Running", statusErr
	}, 100*time.Millisecond)
	cancel()
	if err != nil || st.Self == nil || st.Self.PublicKey != wantKey {
		return fmt.Errorf("reference after round trip: %+v, want node key %s: %v", st, wantKey, err)
	}
	return nil
}

func checkIPNAuthKey(ctx context.Context, n *node) error {
	tc := &testcontrol.Server{RequireAuthKey: "valid-key", Logf: logger.Discard}
	server, err := sys.ListenServer(bridgeIP, tc)
	if err != nil {
		return err
	}
	server.Start()
	defer server.Close()
	tc.ExplicitBaseURL = server.URL
	for _, cli := range []string{sys.RefBinary("tailscale"), filepath.Join(n.dir, "tailscale")} {
		ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		args := loginArgs([]string{"up", "--reset", "--force-reauth"}, server.URL, loginOptions{
			netfilter: "off", timeout: 4 * time.Second, afterHostname: []string{"--auth-key=rejected-key"},
		})
		cmd := sys.InNetns(ctx, n.netns(), append([]string{cli}, n.cliArgs(args...)...)...)
		start := time.Now()
		output, err := cmd.CombinedOutput()
		cancel()
		if err == nil || time.Since(start) >= 4*time.Second || !strings.Contains(string(output), "backend error: invalid authkey") {
			return fmt.Errorf("%s rejected authkey: %v: %s", cli, err, output)
		}
	}
	fmt.Println("PASS: both CLIs immediately report backend error: invalid authkey")
	return nil
}

// Drive the backend with real control maps; no engine reports live connections yet.
