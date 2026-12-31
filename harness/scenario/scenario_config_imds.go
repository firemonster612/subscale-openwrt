// Serve EC2 user-data inside the harness network and compare daemon config loading.

package scenario

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"subscale/harness/sys"
)

const configIMDSAddr = "169.254.169.254"

func init() {
	register(scenarioDef{name: "config-imds", nodes: 1, run: idleRun(configIMDS)})
}

func configIMDS(r scenarioRun) error {
	n := r.nodes[0]
	n.stop()
	// Avoid an inherited HTTP proxy and keep all metadata traffic inside this topology.
	n.env = append(n.env, "NO_PROXY="+configIMDSAddr)
	if err := sys.IP(r.ctx, "addr", "add", configIMDSAddr+"/32", "dev", "tsbr0"); err != nil {
		return err
	}
	var fallback atomic.Bool
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == "PUT" && req.URL.Path == "/latest/api/token" &&
			req.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "300":
			if fallback.Load() {
				http.Error(w, "token endpoint disabled", http.StatusMethodNotAllowed)
				return
			}
			_, _ = io.WriteString(w, " metadata-token\r\n")
		case req.Method == "GET" && req.URL.Path == "/latest/user-data":
			token, host := "metadata-token", "metadata-v2"
			if fallback.Load() {
				token, host = "", "metadata-v1"
			}
			if got := req.Header.Values("X-aws-ec2-metadata-token"); len(got) != 1 || got[0] != token {
				http.Error(w, "wrong metadata token", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush() // Force chunked framing.
			fmt.Fprintf(w, `{"version":"alpha0","enabled":false,"hostname":%q}`, host)
		default:
			http.NotFound(w, req)
		}
	})}
	listener, err := net.Listen("tcp4", configIMDSAddr+":80")
	if err != nil {
		return err
	}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	n.daemonArgs = []string{"--config=vm:user-data"}
	omit, err := n.omits("aws")
	if err != nil {
		return err
	}
	if !omit {
		if err := n.start(r.ctx, n.impl); err != nil {
			return err
		}
		if err := checkIMDSHostname(r, n, "metadata-v2"); err != nil {
			return err
		}
		fallback.Store(true)
		if err := recordAPI(r, n, "POST", "reload-config", ""); err != nil {
			return err
		}
		if err := checkIMDSHostname(r, n, "metadata-v1"); err != nil {
			return err
		}
		n.stop()
		if err := sys.IP(r.ctx, "-n", n.netns(), "route", "add", "unreachable", configIMDSAddr+"/32"); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	code, err := n.runToExit(ctx, n.impl)
	if err != nil || code != 1 {
		return fail("required unavailable metadata: exit %d: %v", code, err)
	}
	r.record("metadata.unavailable.exit", code)
	n.daemonArgs = []string{"--config=optional:vm:user-data"}
	if err := n.start(r.ctx, n.impl); err != nil {
		return err
	}
	return recordAPI(r, n, "POST", "reload-config", "")
}

func checkIMDSHostname(r scenarioRun, n *node, want string) error {
	out, stderr, code, err := n.cli(r.ctx, "get", "hostname")
	if err != nil || code != 0 || strings.TrimSpace(out) != want {
		return fail("metadata hostname: exit %d, stdout %q, stderr %q: %v", code, out, stderr, err)
	}
	r.record("metadata.hostname", strings.TrimSpace(out))
	return nil
}
