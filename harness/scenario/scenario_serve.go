// Compare serve configuration through LocalAPI and the pinned CLI.

package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "serve-config", nodes: 1, setup: magicDNSSetup, run: bodyRun(serveConfig)},
		scenarioDef{name: "omit-serve", nodes: 1, byName: true, run: bodyRun(omittedServe)})
}

type serveClient struct {
	client localAPIClient
	node   *node
	scenarioRun
}

func newServeClient(r scenarioRun, n *node) *serveClient {
	return &serveClient{n.localAPIClient(), n, r}
}
func (s *serveClient) request(ctx context.Context, method, body, etag string) (int, string, string, error) {
	var headers http.Header
	if etag != "" {
		headers = http.Header{"If-Match": {etag}}
	}
	res, err := s.client.stream(ctx, method, "/localapi/v0/serve-config", strings.NewReader(body), headers, 5*time.Second)
	if err != nil {
		return 0, "", "", err
	}
	defer res.Body.Close()
	if want := fmt.Sprintf("%d %s", res.StatusCode, http.StatusText(res.StatusCode)); res.Status != want {
		return res.StatusCode, "", "", fail("serve status line %q, want %q", res.Status, want)
	}
	data, err := io.ReadAll(res.Body)
	return res.StatusCode, string(data), res.Header.Get("Etag"), err
}
func (s *serveClient) expect(ctx context.Context, method, body, etag string, want int) (string, string, error) {
	code, data, tag, err := s.request(ctx, method, body, etag)
	s.record("serve.localapi", map[string]any{"method": method, "status": code, "body": data, "etag": tag})
	if err != nil || code != want {
		return "", "", fmt.Errorf("serve %s: %d %s: %v", method, code, data, err)
	}
	if method == "GET" && code == 200 {
		sum := sha256.Sum256([]byte(data))
		if tag != hex.EncodeToString(sum[:]) {
			return "", "", fail("ETag does not hash config: %q %s", data, tag)
		}
	}
	return data, tag, nil
}
func serveCLI(r scenarioRun, n *node, args ...string) error {
	cmd := sys.InNetns(r.ctx, n.netns(), append([]string{sys.RefBinary("tailscale")}, n.cliArgs(args...)...)...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	r.record("serve.reference-cli", map[string]any{"args": args, "stdout": out.String(), "stderr": stderr.String(), "success": err == nil})
	if err != nil {
		return fmt.Errorf("reference %v: %v %s", args, err, stderr.String())
	}
	return nil
}
func serveConfig(r scenarioRun) error {
	n := r.nodes[0]
	s := newServeClient(r, n)
	defer s.client.transport.CloseIdleConnections()
	_, initial, err := s.expect(r.ctx, "GET", "", "", 200)
	if err != nil {
		return err
	}
	config := `{"TCP":{"8080":{"HTTP":true}},"Web":{"node0.tail.test:8080":{"Handlers":{"/":{"Text":"hello \u003c\u0026\u003e"}}}}}`
	if _, _, err = s.expect(r.ctx, "POST", config, initial, 200); err != nil {
		return err
	}
	data, etag, err := s.expect(r.ctx, "GET", "", "", 200)
	if err != nil {
		return err
	}
	if data != config {
		return fail("serve round trip: %s", data)
	}
	if _, _, err = s.expect(r.ctx, "POST", "{}", initial, 412); err != nil {
		return err
	}
	if _, _, err = s.expect(r.ctx, "POST", `{"TCP":{"8080":{"HTTPS":true}}}`, etag, 500); err != nil {
		return err
	}
	for _, method := range []string{"PUT", "HEAD"} {
		if _, _, err = s.expect(r.ctx, method, "", "", 405); err != nil {
			return err
		}
	}
	for _, input := range []string{
		`{"Services":{"svc:a":{"Tun":true,"TCP":{"8087":{}}}}}`,
	} {
		if _, _, err = s.expect(r.ctx, "POST", input, "", 500); err != nil {
			return err
		}
	}
	socketConfig, _ := json.Marshal(map[string]any{"TCP": map[string]any{"8087": map[string]any{"TCPForward": "unix:" + n.socket()}}})
	if _, _, err = s.expect(r.ctx, "POST", string(socketConfig), "", 500); err != nil {
		return err
	}
	if err = serveState(r, n, data); err != nil {
		return err
	}
	if err = servePermissions(r, n); err != nil {
		return err
	}
	if _, _, err = s.expect(r.ctx, "POST", "{}", "", 200); err != nil {
		return err
	}
	for _, input := range []string{
		`{"TCP":{"8085":{"TCPForward":"unix:/run/not-present.sock"}}}`,
		`{"Web":{"a:80":{"Handlers":{"/":{"Path":"/work"}}}}}`,
	} {
		if _, _, err = s.expect(r.ctx, "POST", input, "", 200); err != nil {
			return err
		}
		if _, _, err = s.expect(r.ctx, "POST", "{}", "", 200); err != nil {
			return err
		}
	}
	cmd := sys.InNetns(r.ctx, n.netns(), append([]string{sys.RefBinary("tailscale")}, n.cliArgs("serve", "set-raw")...)...)
	cmd.Stdin = strings.NewReader(`{"TCP":{"8084":{"TCPForward":"127.0.0.1:3000"}}}`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("set-raw: %v %s", err, out)
	}
	r.record("serve.set-raw", string(out))
	if _, _, err = s.expect(r.ctx, "POST", "{}", "", 200); err != nil {
		return err
	}
	if err = serveCLI(r, n, "serve", "--bg", "--http=8081", "http://127.0.0.1:3000"); err != nil {
		return err
	}
	if err = serveCLI(r, n, "serve", "status"); err != nil {
		return err
	}
	if err = serveCLI(r, n, "serve", "status", "--json"); err != nil {
		return err
	}
	if _, _, err = s.expect(r.ctx, "POST", "{}", "", 200); err != nil {
		return err
	}
	if err = serveCLI(r, n, "serve", "--bg", "http://127.0.0.1:3000"); err != nil {
		return err
	}
	if err = serveCLI(r, n, "serve", "status"); err != nil {
		return err
	}
	if _, _, err = s.expect(r.ctx, "POST", "{}", "", 200); err != nil {
		return err
	}
	return serveForeground(r.ctx, s)
}
func serveState(r scenarioRun, n *node, want string) error {
	data, err := os.ReadFile(filepath.Join(n.dir, "state"))
	if err != nil {
		return err
	}
	var state map[string][]byte
	if err = json.Unmarshal(data, &state); err != nil {
		return err
	}
	var key string
	for k, v := range state {
		if strings.HasPrefix(k, "_serve/") {
			key = k
			if string(v) != want {
				return fail("persisted serve bytes %q != %q", v, want)
			}
		}
	}
	if key == "" {
		return fail("missing _serve state key")
	}
	profiles := state["_profiles"]
	var all map[string]struct{ ID string }
	if err = json.Unmarshal(profiles, &all); err != nil {
		return err
	}
	if _, ok := all[strings.TrimPrefix(key, "_serve/")]; !ok {
		return fail("serve key has no profile: %s %s", key, profiles)
	}
	r.record("serve.persistence", "_serve/<current-profile>: canonical JSON bytes")
	return nil
}
func servePermissions(r scenarioRun, n *node) error {
	for _, operator := range []string{"", "nobody"} {
		if _, err := n.patchPrefs(r.ctx, `{"OperatorUserSet":true,"OperatorUser":"`+operator+`"}`); err != nil {
			return fmt.Errorf("serve operator: %w", err)
		}
		for _, body := range []string{`{}`, `{"Web":{"a:80":{"Handlers":{"/":{"Path":"/work"}}}}}`, `{"TCP":{"80":{"TCPForward":"unix:/run/a.sock"}}}`} {
			argv := append([]string{"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", sys.RefBinary("tailscale")},
				n.cliArgs("debug", "localapi", "POST", "/localapi/v0/serve-config", body)...)
			cmd := sys.InNetns(r.ctx, n.netns(), argv...)
			out, err := cmd.CombinedOutput()
			r.record("serve.permissions", map[string]any{"operator": operator, "config": body, "success": err == nil, "output": string(out)})
			if operator == "" && err == nil {
				return fail("unprivileged serve write allowed")
			}
		}
	}
	_, _, err := n.localAPIRequest(r.ctx, "PATCH", "/localapi/v0/prefs", `{"OperatorUserSet":true,"OperatorUser":""}`)
	return err
}
func omittedServe(r scenarioRun) error {
	n := r.nodes[0]
	for _, path := range []string{"serve-config", "query-feature"} {
		for _, method := range []string{"GET", "POST"} {
			if err := recordAPI(r, n, method, path, `{}`); err != nil {
				return err
			}
		}
	}
	for _, args := range [][]string{{"serve", "status"}, {"funnel", "status"}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	return nil
}
