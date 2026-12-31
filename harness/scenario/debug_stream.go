// Check streamed notifications and diagnostic JSON beyond the LocalAPI reply buffer.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"subscale/harness/sys"
	"time"

	"tailscale.com/tailcfg"
)

func debugNotify(r scenarioRun, n *node) error {
	wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	client := n.localAPIClient()
	defer client.transport.CloseIdleConnections()
	response, err := client.stream(wait, "GET", "/localapi/v0/watch-ipn-bus?mask=0", nil, nil, 0)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	decoder := json.NewDecoder(response.Body)
	for _, tc := range []struct{ id, body string }{
		{"injected", `{"Version":"debug-core","ErrMessage":"injected","State":5,"BrowseToURL":"https://example.test/","LoginFinished":{}}`},
		{"structured", `{
			"ErrMessage":"structured",
			"Version":"debug-core",
			"Engine":{"RBytes":17,"LiveDERPs":1,"Ignored":true},
			"InitialStatus":{"BackendState":"Running"},
			"SelfChange":{"ID":12,"Unknown":true},
			"Health":{"Warnings":{"test":{"WarnableCode":"test","Severity":"low","Title":"test",
				"Text":"See details.","PrimaryAction":{"Label":"Learn more","URL":"https://example.test/"}}}},
			"IncomingFiles":[null,{"Name":"download","Received":3,"Done":false}],
			"OutgoingFiles":[{},null,{"Name":"upload","Finished":true,"Extra":"ignored"}],
			"DriveShares":[],
			"FilesWaiting":{},
			"ClientVersion":{"LatestVersion":"9.9.9","Notify":true,"RunningLatest":false,"Unknown":12},
			"SuggestedExitNode":"n123",
			"LocalTCPPort":0,
			"PeersRemoved":[17]
		}`},
	} {
		code, out, err := n.localAPIRequest(wait, "POST", "/localapi/v0/debug?action=notify", tc.body)
		if err != nil || code != 200 {
			return fmt.Errorf("inject %s notify: %d %s %v", tc.id, code, out, err)
		}
		for {
			var value map[string]any
			if err := decoder.Decode(&value); err != nil {
				return err
			}
			if value["ErrMessage"] == tc.id {
				r.record("debug.notify", value)
				break
			}
		}
	}
	return nil
}

func debugWatchEngine(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 6*time.Second)
	defer cancel()
	out, stderr, exit, err := n.cli(ctx, "debug", "watch-ipn", "--engine-updates", "--count=1")
	if err != nil || exit != 0 {
		return fmt.Errorf("watch-ipn --engine-updates: %d %s: %v", exit, stderr, err)
	}
	var notify struct {
		Engine map[string]any
	}
	if err := json.Unmarshal([]byte(out), &notify); err != nil || notify.Engine == nil {
		return fmt.Errorf("expected an engine update: %s: %v", out, err)
	}
	r.record("debug.notify-engine", notify.Engine)
	return nil
}

func debugWatchPolicy(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	client := n.localAPIClient()
	defer client.transport.CloseIdleConnections()
	response, err := client.stream(ctx, "GET", "/localapi/v0/watch-ipn-bus?mask=131072", nil, nil, 0)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var notify struct{ Policy json.RawMessage }
	if err := json.NewDecoder(response.Body).Decode(&notify); err != nil {
		return err
	}
	r.record("debug.notify-policy", notify.Policy)
	return nil
}

func debugPeerNotify(r scenarioRun, n *node) error {
	for _, mask := range []int{0, 4096, 32768} {
		if err := debugPeerNotifyMask(r, n, mask); err != nil {
			return err
		}
	}
	return nil
}

func debugPeerNotifyMask(r scenarioRun, n *node, mask int) error {
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	client := n.localAPIClient()
	defer client.transport.CloseIdleConnections()
	path := fmt.Sprintf("/localapi/v0/watch-ipn-bus?mask=%d", mask)
	response, err := client.stream(ctx, "GET", path, nil, nil, 0)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	const body = `{"ErrMessage":"peer fixture","PeerChangedPatch":[{"NodeID":9999,"Online":true}],"PeersRemoved":[10000],"UserProfiles":{"123":{"ID":123}}}`
	decoder := json.NewDecoder(response.Body)
	for range 2 {
		code, out, err := n.localAPIRequest(ctx, "POST", "/localapi/v0/debug?action=notify", body)
		if err != nil || code != 200 {
			return fmt.Errorf("inject peer patch: %d %s %v", code, out, err)
		}
		for {
			var notify struct {
				ErrMessage       string `json:",omitempty"`
				PeerChangedPatch []struct {
					NodeID int
					Online bool
				} `json:",omitempty"`
				PeersChanged []struct {
					ID   int
					Name string
				} `json:",omitempty"`
				PeersRemoved []int                      `json:",omitempty"`
				UserProfiles map[string]json.RawMessage `json:",omitempty"`
			}
			if err := decoder.Decode(&notify); err != nil {
				return err
			}
			if notify.ErrMessage == "peer fixture" {
				r.record("debug.notify-peer", map[string]any{"mask": mask, "notification": notify})
				break
			}
		}
	}
	return nil
}

func debugLarge(r scenarioRun, n *node) error {
	self, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	rules := make([]tailcfg.FilterRule, 180)
	for i := range rules {
		rules[i] = tailcfg.FilterRule{
			SrcIPs:   []string{"100.64.0.0/10"},
			DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRange{First: uint16(i), Last: uint16(i)}}},
		}
	}
	if !r.t.control.AddRawMapResponse(self, &tailcfg.MapResponse{Node: debugSelfNode(r.t, self), PacketFilter: rules}) {
		return fmt.Errorf("inject large filter")
	}
	wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitForDelay(wait, func() (bool, error) {
		_, body, err := n.localAPIRequest(wait, "GET", "/localapi/v0/debug-packet-filter-rules", "")
		if err != nil {
			return false, err
		}
		var got []any
		return json.Unmarshal([]byte(body), &got) == nil && len(got) == len(rules), nil
	}, 10*time.Millisecond); err != nil {
		return err
	}
	for _, path := range []string{"debug-packet-filter-rules", "debug-packet-filter-matches"} {
		code, body, err := n.localAPIRequest(wait, "GET", "/localapi/v0/"+path, "")
		if err != nil {
			return err
		}
		var value []any
		if err := json.Unmarshal([]byte(body), &value); err != nil {
			return err
		}
		if code != 200 || len(body) < 16384 || len(value) != len(rules) {
			return fmt.Errorf("large %s: %d, %d bytes, %d items", path, code, len(body), len(value))
		}
		canonical, err := json.Marshal(value)
		if err != nil {
			return err
		}
		r.record("debug.large", map[string]any{"path": path, "status": code, "items": len(value), "sha256": fmt.Sprintf("%x", sha256.Sum256(canonical))})
	}
	return nil
}

func debugPretty(r scenarioRun, n *node) error {
	const patch = `{"NotepadURLsSet":true,"NotepadURLs":true,"ShieldsUpSet":true,"ShieldsUp":true,"RunSSHSet":true,"RunSSH":true,"AdvertiseRoutesSet":true,"AdvertiseRoutes":["192.0.2.0/24"],"AdvertiseTagsSet":true,"AdvertiseTags":["tag:debug"],"NoSNATSet":true,"NoSNAT":true,"NetfilterModeSet":true,"NetfilterMode":1}`
	if _, err := n.patchPrefs(r.ctx, patch); err != nil {
		return fmt.Errorf("debug pretty prefs: %w", err)
	}
	out, stderr, exit, err := n.cli(r.ctx, "debug", "prefs", "--pretty")
	if err != nil {
		return err
	}
	r.record("debug.pretty-nondefault", cliStreams{Stdout: out, Stderr: stderr, Exit: exit})
	return nil
}

func debugClientVersion(r scenarioRun, n *node) error {
	const prefs = `{"AutoUpdateSet":{"CheckSet":true},"AutoUpdate":{"Check":true}}`
	if _, err := n.patchPrefs(r.ctx, prefs); err != nil {
		return err
	}
	self, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	if !r.t.control.AddRawMapResponse(self, &tailcfg.MapResponse{
		ClientVersion: &tailcfg.ClientVersion{LatestVersion: "99.0.0", Notify: true},
		DNSConfig:     &tailcfg.DNSConfig{CertDomains: []string{"debug-version.test"}},
	}) {
		return fmt.Errorf("inject version")
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		code, body, err := n.localAPIRequest(ctx, "GET", "/localapi/v0/cert-domains", "")
		return code == 200 && body == "[\"debug-version.test\"]\n", err
	}); err != nil {
		return err
	}
	out, stderr, exit, err := n.cli(ctx, "debug", "watch-ipn", "--initial-client-version", "--count=1")
	if err != nil || exit != 0 {
		return fmt.Errorf("watch initial version: %d %s %v", exit, stderr, err)
	}
	var notify struct{ ClientVersion json.RawMessage }
	if err := json.Unmarshal([]byte(out), &notify); err != nil {
		return err
	}
	r.record("debug.notify-client-version", notify.ClientVersion)
	return nil
}

func debugWatchFlags(r scenarioRun, n *node) error {
	const fixture = `{"ErrMessage":"watch flag fixture","PeerChangedPatch":[{"NodeID":9999,"Online":true}],"PeersRemoved":[10000],"Health":{"Warnings":{"fixture":{"WarnableCode":"fixture","Text":"Fix this.","PrimaryAction":{"Label":"Learn more","URL":"https://example.com/help"}}}}}`
	for _, flags := range [][]string{
		{"--peer-changes=true", "--peer-patches=false"},
		{"--peer-changes=false", "--peer-patches=true"},
		{"--health-actions"},
	} {
		if err := debugWatchOne(r, n, fixture, flags); err != nil {
			return err
		}
	}
	return nil
}

func debugWatchOne(r scenarioRun, n *node, fixture string, flags []string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	args := append([]string{"debug", "watch-ipn", "--count=1"}, flags...)
	cmd := n.cliCommand(ctx, 0, args...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	defer stopProcess(cmd)
	log := bufio.NewReader(stderr)
	connected, err := log.ReadString('\n')
	if err != nil || connected != "Connected.\n" {
		return fail("watch %v did not connect: %q, %v", flags, connected, err)
	}
	code, body, err := n.localAPIRequest(ctx, "POST", "/localapi/v0/debug?action=notify", fixture)
	if err != nil || code != 200 {
		return fail("inject watch notification: %d %q: %v", code, body, err)
	}
	tail, err := io.ReadAll(log)
	if err != nil {
		return err
	}
	exit, err := processExitCode(cmd.Wait())
	if err != nil {
		return err
	}
	if exit != 0 || !strings.Contains(stdout.String(), "watch flag fixture") {
		return fail("watch %v did not print the injected notification: %d %q %q", flags, exit, stdout.String(), tail)
	}
	r.record("debug.watch-flags", cliResult{Args: args, Exit: exit, Stdout: stdout.String(), Stderr: connected + string(tail)})
	return nil
}
