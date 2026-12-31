// Reproduce DoH review findings through application DNS sockets.

package scenario

import (
	"context"
	_ "embed"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/net/http2"
)

func init() {
	for _, finding := range []string{"do1", "do2", "do3", "do4", "do5", "do6", "do8"} {
		register(scenarioDef{name: "magicdns-doh-" + finding, nodes: 1, setup: magicDNSDoHSetup, acceptDNS: true,
			run: bodyRun(func(r scenarioRun) error { return magicDNSDoHVariant(r, r.nodes[0], finding) })})
	}
}

type dohConnKey struct{}

func dohConnContext(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, dohConnKey{}, conn)
}

// Refuse this stream before processing it, then let the client retry elsewhere.
func dohGoaway(r *http.Request, last uint32) bool {
	if r.ProtoMajor != 2 {
		return false
	}
	conn := r.Context().Value(dohConnKey{}).(net.Conn)
	if err := http2.NewFramer(conn, nil).WriteGoAway(last, http2.ErrCodeNo, nil); err != nil {
		return false
	}
	<-r.Context().Done()
	return true
}

// Flush only the invalid headers: waiting for any body would miss the deadline.
func dohErrorHeaders(w http.ResponseWriter, r *http.Request, name string) bool {
	if !strings.HasPrefix(name, "badstatusbody.") && !strings.HasPrefix(name, "badtypebody.") {
		return false
	}
	w.Header().Set("Content-Type", "application/dns-message")
	if strings.HasPrefix(name, "badstatusbody.") {
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
	}
	w.(http.Flusher).Flush()
	<-r.Context().Done()
	return true
}

func magicDNSDoHVariant(r scenarioRun, n *node, variant string) error {
	if variant == "do6" && n.impl.daemon == oursImpl {
		rss, err := n.finishMemory()
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(n.dir, "doh-unused-rss.txt"), []byte(rss), 0600); err != nil {
			return err
		}
	}
	out, err := runDNSProbe(r.ctx, n, "-u", "-c", dohSocketProbe, variant)
	if err != nil {
		return fmt.Errorf("DoH %s: %w: %s", variant, err, out)
	}
	r.record(variant, strings.Split(strings.TrimSpace(string(out)), "\n"))
	return nil
}

//go:embed scripts/doh_socket_probe.py
var dohSocketProbe string
