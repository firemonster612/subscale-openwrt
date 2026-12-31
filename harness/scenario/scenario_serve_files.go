// Compare streamed file and text serving.

package scenario

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "serve-files", nodes: 2, setup: magicDNSSetup, run: bodyRun(serveFiles)},
		scenarioDef{name: "us-serve-files", nodes: 2, userspace: []int{1}, setup: magicDNSSetup, run: bodyRun(serveFiles)})
}

func serveFiles(r scenarioRun) error {
	nodes := r.nodes
	a, b := nodes[0], nodes[1]
	root := filepath.Join(b.dir, "www")
	if err := os.MkdirAll(filepath.Join(root, "large"), 0755); err != nil {
		return err
	}
	for i := 0; i < 80; i++ {
		name := filepath.Join(root, "large", fmt.Sprintf("item-%03d.txt", i))
		if err := os.WriteFile(name, []byte("data"), 0644); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "indexed"), 0755); err != nil {
		return err
	}
	for name, data := range map[string]string{"hello.txt": "hello world\n", "unknown": "plain text\n", "binary": "\x00\x01\x02",
		"a&b?.txt": "escaped\n", "javascript:alert(1)": "safe\n", "quote'[x].txt": "escaped\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0644); err != nil {
			return err
		}
	}
	if err := os.Symlink("../hello.txt", filepath.Join(root, "indexed", "index.html")); err != nil {
		return err
	}
	if err := os.Symlink("hello.txt", filepath.Join(root, "link")); err != nil {
		return err
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "outside")); err != nil {
		return err
	}
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	handlers := map[string]any{
		"/files/":      map[string]string{"Path": root},
		"/single.txt":  map[string]string{"Path": filepath.Join(root, "hello.txt")},
		"/text":        map[string]string{"Text": "text\x00response\n"},
		"/redirect304": map[string]string{"Redirect": "304:/text"},
	}
	cfg := map[string]any{
		"TCP": map[string]any{"8080": map[string]bool{"HTTP": true}},
		"Web": map[string]any{"node1.tail.test:8080": map[string]any{"Handlers": handlers}},
	}
	data, _ := json.Marshal(cfg)
	code, body, _, err := s.request(r.ctx, "POST", string(data), "")
	if err != nil || code != 200 {
		return fail("file config: %d %s %v", code, body, err)
	}
	state, err := b.status(r.ctx)
	if err != nil {
		return err
	}
	for _, ip := range state.Self.TailscaleIPs {
		out, err := sys.InNetns(r.ctx, a.netns(), "python3", "-u", "-c", serveFilesProbe, ip, b.impl.daemon.String()).CombinedOutput()
		if err != nil {
			return fail("serve files: %v %s", err, out)
		}
		r.record("serve.files", strings.TrimSpace(string(out)))
	}
	return nil
}

//go:embed scripts/serve_files_probe.py
var serveFilesProbe string
