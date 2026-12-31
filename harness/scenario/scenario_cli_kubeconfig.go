// Compare kubeconfig CLI output, file selection, and merges against Tailscale.

package scenario

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/tailcfg"
)

const (
	kubeOperator  = "node1.tail.test"
	kubeService   = "kube-service.tail.test."
	kubeServiceIP = "100.101.102.103"
)

func init() {
	register(scenarioDef{name: "cli-kubeconfig", nodes: 2, setup: kubeconfigSetup, run: bodyRun(cliKubeconfig)})
}

func kubeconfigSetup(r *scenarioRun) error {
	r.t.control.MagicDNSDomain = "tail.test"
	r.t.control.DNSConfig = &tailcfg.DNSConfig{
		Proxied: true,
		ExtraRecords: []tailcfg.DNSRecord{
			{Name: kubeService, Type: "A", Value: kubeServiceIP},
			{Name: "on.", Type: "A", Value: kubeServiceIP},
			{Name: "bad-service.tail.test.", Type: "A", Value: "1.2.3"},
		},
	}
	return nil
}

func cliKubeconfig(r scenarioRun) error {
	n := r.nodes[0]
	if err := waitPeers(r.ctx, n, 10*time.Second, kubeOperator, func(st nodeStatus) bool {
		for _, p := range st.Peer {
			if p.DNSName == kubeOperator+"." {
				return true
			}
		}
		return false
	}); err != nil {
		return err
	}
	for _, args := range [][]string{nil, {"--help"}, {"--http=oops"}, {"%xy"}, {"missing"}, {"kube-service"}, {"bad-service"}} {
		if err := recordCLI(r, n, append([]string{"configure", "kubeconfig"}, args...)...); err != nil {
			return err
		}
	}

	home := filepath.Join(n.dir, "kube-home")
	initial := filepath.Join(home, ".kube", "config")
	if err := runKubeconfig(r, home, "", 0, "NODE1"); err != nil {
		return err
	}
	if err := observeKubeconfig(r, "kubeconfig.new", initial); err != nil {
		return err
	}

	existing := filepath.Join(n.dir, "existing")
	if err := os.WriteFile(existing, []byte(existingKubeconfig), 0o640); err != nil {
		return err
	}
	paths := strings.Join([]string{filepath.Join(n.dir, "missing"), home, existing}, ":")
	if err := runKubeconfig(r, home, paths, 0, "--http", "https://NODE1.tail.test./ignored"); err != nil {
		return err
	}
	if err := runKubeconfig(r, home, paths, 0, "http://node1"); err != nil {
		return err
	}
	if err := observeKubeconfig(r, "kubeconfig.merged", existing); err != nil {
		return err
	}
	bad := filepath.Join(n.dir, "invalid")
	if err := os.WriteFile(bad, []byte("kind: Pod\n"), 0o600); err != nil {
		return err
	}
	if err := runKubeconfig(r, home, bad, 1, "node1"); err != nil {
		return err
	}
	if err := observeKubeconfig(r, "kubeconfig.invalid", bad); err != nil {
		return err
	}
	if err := checkKubeconfigRewrite(r, home, "aliases", aliasKubeconfig, 0); err != nil {
		return err
	}
	if err := checkKubeconfigRewrite(r, home, "scalars", scalarKubeconfig, 0); err != nil {
		return err
	}
	for _, value := range []string{"!!bool banana", ".nan", "{null: value}"} {
		if err := checkKubeconfigRewrite(r, home, "invalid-scalar", "apiVersion: v1\nkind: Config\nextra: "+value+"\n", 1); err != nil {
			return err
		}
	}
	if err := runKubeconfig(r, home, strings.Repeat("long", 1050)+":"+initial, 1, "node1"); err != nil {
		return err
	}
	return configureKubeService(r, home)
}

func checkKubeconfigRewrite(r scenarioRun, home, label, source string, exit int) error {
	file := filepath.Join(r.nodes[0].dir, label)
	if err := os.WriteFile(file, []byte(source), 0o600); err != nil {
		return err
	}
	if err := runKubeconfig(r, home, file, exit, "node1"); err != nil {
		return err
	}
	return observeKubeconfig(r, "kubeconfig."+label, file)
}

const aliasKubeconfig = `apiVersion: v1
kind: Config
clusters: [{name: overridden}]
base: &base
  clusters: &clusters
    - {name: existing, cluster: {server: https://existing.example}}
<<: *base
old-clusters: *clusters
preferences:
  <<: [{color: blue}, {color: red, unused: good}]
`

const scalarKubeconfig = `apiVersion: "v1"
kind: 'Config'
preferences:
  item10: ten
  item2: two
  unquoted: yes
  quoted: 'yes'
  decimal: 012
  03: "plain"
  123.456: 0.0000001
  fractional: 1.25
  precision: 9007199254740993
  large: 9223372036854775807
  many: 5.123456789e23
  timestamp: 2025-01-02
  binary: !!binary aGVsbG8=
  nested: !!str 42
  nonspecific: ! on
  nul: !!str "\0"
  literal: |
    one
    two
  folded: >-
    folded
    line
  folded-newline: >
    folded
    line
`

func configureKubeService(r scenarioRun, home string) error {
	client, proxy := r.nodes[0], r.nodes[1]
	clientKey, err := client.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	proxyKey, err := proxy.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	prefix := netip.MustParsePrefix(kubeServiceIP + "/32")
	node := r.t.control.Node(proxyKey).Clone()
	node.AllowedIPs = append(node.AllowedIPs, prefix)
	if !r.t.control.AddRawMapResponse(clientKey, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{node}}) {
		return fmt.Errorf("publish kubeconfig service route")
	}
	if err := waitPeers(r.ctx, client, 10*time.Second, kubeService, func(st nodeStatus) bool {
		for _, peer := range st.Peer {
			for _, allowed := range peer.AllowedIPs {
				if allowed == prefix.String() {
					return true
				}
			}
		}
		return false
	}); err != nil {
		return err
	}

	file := filepath.Join(r.nodes[0].dir, "service", "config")
	paths := filepath.Join(r.nodes[0].dir, "missing") + ":" + file
	if err := runKubeconfig(r, home, paths, 0, "--http", kubeServiceIP); err != nil {
		return err
	}
	if err := observeKubeconfig(r, "kubeconfig.service", file); err != nil {
		return err
	}
	quoted := filepath.Join(r.nodes[0].dir, "quoted-service")
	if err := runKubeconfig(r, home, quoted, 0, "on"); err != nil {
		return err
	}
	return observeKubeconfig(r, "kubeconfig.quoted-service", quoted)
}

const existingKubeconfig = `apiVersion: v1
kind: Config
current-context: other
clusters:
- name: other
  cluster: {server: https://other.example}
- name: node1.tail.test
  cluster: {server: https://old.example}
contexts:
- name: other
  context: {cluster: other, user: other}
users:
- name: other
  user: {token: !!str yes}
preferences: {}
`

func runKubeconfig(r scenarioRun, home, paths string, want int, inputs ...string) error {
	args := append([]string{"configure", "kubeconfig"}, inputs...)
	cmd := r.nodes[0].cliCommand(r.ctx, 0, args...)
	cmd.Env = append(cmd.Environ(), "HOME="+home, "KUBECONFIG="+paths)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code, err := processExitCode(cmd.Run())
	if err != nil || code != want {
		return fmt.Errorf("%v: exit %d, want %d, stdout %q, stderr %q: %v", args, code, want, &stdout, &stderr, err)
	}
	r.record("kubeconfig.cli", cliResult{Args: args, Exit: code, Stdout: stdout.String(), Stderr: stderr.String()})
	return nil
}

func observeKubeconfig(r scenarioRun, label, path string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	r.record(label, map[string]any{"yaml": string(body), "mode": info.Mode().Perm()})
	return nil
}
