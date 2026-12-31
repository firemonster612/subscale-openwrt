// Compare debug metrics against scripted LocalAPI scrapes.

package scenario

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

func init() {
	register(scenarioDef{name: "metrics-watch", nodes: 2, run: idleRun(metricsWatch), line: rawLine})
}

func metricsWatch(r scenarioRun) error {
	for _, n := range r.nodes {
		if err := metricsWatchNode(r, n); err != nil {
			return err
		}
	}
	return nil
}

func metricsWatchNode(r scenarioRun, n *node) error {
	mock := *n
	mock.dir = filepath.Join(n.dir, "metrics-watch")
	if err := os.Mkdir(mock.dir, 0o755); err != nil {
		return err
	}
	if err := os.Symlink(filepath.Join(n.dir, "tailscale"), filepath.Join(mock.dir, "tailscale")); err != nil {
		return err
	}
	listener, err := net.Listen("unix", mock.socket())
	if err != nil {
		return err
	}
	scrapes := []string{
		"# TYPE hit counter\nhit 2\nlong_gauge 5\nfloat 1.5\nlabel{key=\"two words\"} 1\n" +
			"m{peer=\"é\"} 7\n\u00a0sep\u2003 4\u0085\n" + metricSeries("old", 4096-5),
		"long_gauge -3\nnew 9\nhit 12\nfloat 2\nlabel{key=\"two words\"} 2\n" +
			"m{peer=\"é\"} 9\nsep 5\n" + metricSeries("next", 4096-6),
		"hit 12\nnew 10\nnext0000 2\n" + metricSeries("extra", 4096),
		"long_gauge -3\nhit 12\nnew 10\n" + metricSeries("extra", 4096),
	}
	var calls atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != "/localapi/v0/metrics" {
			http.NotFound(w, req)
			return
		}
		at := int(calls.Add(1)) - 1
		if at == len(scrapes) {
			http.Error(w, "stop scraping", http.StatusBadRequest)
			return
		}
		if at < len(scrapes) {
			_, _ = io.WriteString(w, scrapes[at])
		}
	})}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	stdout, stderr, code, err := mock.cli(r.ctx, "debug", "metrics", "--watch")
	if err != nil {
		return err
	}
	if calls.Load() != int32(len(scrapes)+1) {
		return fmt.Errorf("metrics watch made %d scrape requests: %s", calls.Load(), stderr)
	}
	if n.impl.cli == oursImpl {
		const warning = "metrics watch: extra series skipped\n"
		var ok bool
		stderr, ok = strings.CutPrefix(stderr, warning)
		if !ok || strings.Contains(stderr, warning) {
			return fmt.Errorf("metrics watch must warn once: %q", stderr)
		}
	}
	r.record("metrics-watch", map[string]any{"stdout": stdout, "stderr": stderr, "exit": code})
	return nil
}

func metricSeries(prefix string, count int) string {
	var body strings.Builder
	for i := range count {
		fmt.Fprintf(&body, "%s%04d 1\n", prefix, i)
	}
	return body.String()
}
