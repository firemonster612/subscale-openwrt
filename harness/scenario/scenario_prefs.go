// Compare preference CLI round trips and LocalAPI validation in every driving pairing.

package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"subscale/harness/command"
	"subscale/harness/sys"

	"github.com/safchain/ethtool"
)

func init() {
	register(scenarioDef{name: "prefs-flags", nodes: 1, beforeUp: prefsBeforeLogin, run: bodyRun(prefsFlags)})
	command.RegisterInternal("prefs-forwarding-fixture", func(context.Context, []string) error {
		e, err := ethtool.NewEthtool()
		if err != nil {
			return err
		}
		defer e.Close()
		return e.Change("eth0", map[string]bool{"rx-udp-gro-forwarding": true, "rx-gro-list": false})
	})
}

func prefsFlags(r scenarioRun) error {
	n := r.nodes[0]
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	if out, err := sys.InNetns(r.ctx, n.netns(), self, "prefs-forwarding-fixture").CombinedOutput(); err != nil {
		return fmt.Errorf("configure identical forwarding offloads: %w: %s", err, out)
	}
	commands := [][]string{
		loginArgs([]string{"up", "--reset"}, r.t.url, loginOptions{hostname: n.hostname(), netfilter: "off"},
			"--advertise-tags=eng,tag:ops", "--report-posture", "--json"),
		{"set", "--accept-dns=false", "--accept-risk=all"},
		{"set", "--advertise-connector=true"}, {"get", "advertise-connector"}, {"set", "--advertise-connector=false"},
		{"set", "--ssh=true"},
		{"get"}, {"get", "--json"}, {"get", "--set-flags"},
		{"set", "--nickname=prefs test", "--operator=root", "--accept-routes", "--report-posture", "--shields-up"},
		{"get", "--json"}, {"get", "--set-flags"}, {"get", "nickname"},
		{"up", "--hostname=changed"}, {"up", "--hostname=changed", "--timeout=1000ms"},
		loginArgs([]string{"up", "--reset"}, r.t.url, loginOptions{hostname: n.hostname(), netfilter: "off"}, "--operator=root", "--json"),
		{"set", "--hostname=prefs.example", "--update-check=false", "--auto-update=false", "--sync=true", "--remote-config=false",
			"--ssh=false", "--webclient=false", "--stateful-filtering=true", "--snat-subnet-routes=false"},
		{"set", "--auto-update=true"}, {"get", "auto-update"}, {"set", "--auto-update=false"},
		{"get", "--json"}, {"get", "sync"}, {"get", "remote-config"},
		loginArgs([]string{"up"}, r.t.url, loginOptions{hostname: "prefs.example", netfilter: "off"}, "--snat-subnet-routes=false"),
		{"set", "--advertise-routes=10.20.0.0/16,10.10.0.0/16"},
		{"set", "--advertise-exit-node=true"}, {"set", "--snat-subnet-routes=false", "--advertise-exit-node=true"},
		{"get", "advertise-routes"}, {"get", "advertise-exit-node"},
		{"set", "--advertise-routes="}, {"get", "advertise-exit-node"},
		{"set", "--advertise-exit-node=false"},
		{"set", "--relay-server-port=0", "--relay-server-static-endpoints=192.0.2.2:9,[2001:db8::1]:80,192.0.2.2:9"},
		{"get", "--json"},
		{"set", "--relay-server-port=", "--relay-server-static-endpoints="},
		{"set", "--exit-node=100.64.99.99", "--exit-node-allow-lan-access"},
		{"get", "exit-node"}, {"set", "--exit-node=", "--exit-node-allow-lan-access=false"},
		{"set", "--exit-node=auto:any"}, {"get", "exit-node"},
		loginArgs([]string{"up"}, r.t.url, loginOptions{hostname: "prefs.example", netfilter: "off"}, "--snat-subnet-routes=false"),
		{"set", "--exit-node="},
		{"set", "--sync=false"}, {"get", "sync"}, {"set", "--sync=true"},
		{"set", "--relay-server-port=65536"}, {"set", "--relay-server-static-endpoints=bad"},
		{"set", "--hostname=badhostname.tailscale."},
		{"set", "--hostname=foo.."},
		{"up", "--hostname=invalid_label"}, {"up", "--advertise-tags=123"},
		{"get", "missing"}, {"get", "one", "two"},
		{"down"}, {"up"}, {"get", "--json"},
	}
	for _, args := range commands {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
		if args[0] == "set" || args[0] == "up" || args[0] == "down" {
			if err := recordAPI(r, n, "GET", "prefs", ""); err != nil {
				return err
			}
		}
	}
	const appConnectorPrefs = `{"AutoUpdate":{"Check":true,"Apply":false},"AutoUpdateSet":{"ApplySet":true},"AppConnector":{"Advertise":true},"AppConnectorSet":true}`
	requests := []struct{ method, path, body string }{
		{"POST", "check-prefs", `{"Hostname":"badhostname.tailscale.","AdvertiseRoutes":["10.1.2.3/16"]}`},
		{"PATCH", "prefs", `{"AutoUpdate":{"Check":true,"CheckSet":true},"AppConnector":{"Advertise":true,"AdvertiseSet":true}}`},
		{"PATCH", "prefs", appConnectorPrefs},
		{"POST", "check-prefs", `{"RunSSH":true}`},
		{"POST", "check-prefs", `{"ExitNodeIP":"100.64.99.99","AdvertiseRoutes":["0.0.0.0/0","::/0"]}`},
		{"PATCH", "prefs", `{"Hostname":"badhostname.tailscale.","HostnameSet":true}`},
		{"PATCH", "prefs", `{"InternalExitNodePrior":"fake","InternalExitNodePriorSet":true}`},
		{"GET", "prefs", ""},
	}
	for i, req := range requests {
		r.record("prefs.request", fmt.Sprint(i))
		if err := recordAPI(r, n, req.method, req.path, req.body); err != nil {
			return err
		}
	}
	if err := recordAPI(r, n, "PATCH", "prefs", `{"AdvertiseRoutes":["0.0.0.0/0","::/0","0.0.0.0/0","::/0"],"AdvertiseRoutesSet":true}`); err != nil {
		return err
	}
	for _, args := range [][]string{{"get", "advertise-exit-node"}, {"set", "--advertise-routes=10.0.0.0/8"},
		{"get", "advertise-exit-node"}, {"get", "advertise-routes"}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	if err := prefsStored(r, n); err != nil {
		return err
	}
	out, _, code, err := n.cli(r.ctx, "status", "--json")
	if err != nil || code != 0 {
		return fmt.Errorf("status: exit %d: %w", code, err)
	}
	stable, err := stableStatus(out)
	r.record("prefs.status", stable)
	return err
}

func prefsStored(r scenarioRun, n *node) error {
	raw, err := os.ReadFile(filepath.Join(n.dir, "state"))
	if err != nil {
		return err
	}
	var store map[string][]byte
	if err := json.Unmarshal(raw, &store); err != nil {
		return err
	}
	prefs := store[string(store["_current-profile"])]
	var indented bytes.Buffer
	if err := json.Indent(&indented, prefs, "", "\t"); err != nil {
		return err
	}
	if !bytes.Equal(indented.Bytes(), prefs) {
		return fail("stored prefs are not tab-indented")
	}
	var values map[string]any
	if err := json.Unmarshal(prefs, &values); err != nil {
		return err
	}
	delete(values, "Config")
	r.record("prefs.stored", values)
	var profiles map[string]struct{ Name string }
	if err := json.Unmarshal(store["_profiles"], &profiles); err != nil {
		return err
	}
	for _, p := range profiles {
		r.record("prefs.profile-name", p.Name)
	}
	return nil
}

func prefsBeforeLogin(r scenarioRun) error {
	n := r.nodes[0]
	body := `{"RunSSH":true,"RunSSHSet":true,"RunWebClient":true,"RunWebClientSet":true,"ForceDaemon":true,"ForceDaemonSet":true}`
	if err := recordAPI(r, n, "PATCH", "prefs", body); err != nil {
		return err
	}
	return recordAPI(r, n, "GET", "prefs", "")
}
