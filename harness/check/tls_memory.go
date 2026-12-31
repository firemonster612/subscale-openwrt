// Measure the public control and DERP clients together against real Go servers.

package check

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

func init() { command.Register("tlsmemorycheck", tlsMemoryCheck) }

// tlsMemoryCheck takes no mode: its one optional argument is the binary to measure.
func tlsMemoryCheck(ctx context.Context, args []string) error {
	binary := sys.NativeBinary("tlsmemorycheck")
	switch len(args) {
	case 1:
	case 2:
		binary = args[1]
	default:
		return fmt.Errorf("usage: tsharness tlsmemorycheck [binary to measure]")
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "tls-memory-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	derps, closeDERP, err := controlDERP()
	if err != nil {
		return err
	}
	defer closeDERP()
	tc := &testcontrol.Server{Logf: logger.Discard, DERPMap: derps}
	server := httptest.NewTLSServer(tc)
	defer server.Close()
	tc.ExplicitBaseURL = server.URL
	roots := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		return err
	}
	port := derps.Regions[1].Nodes[0].DERPPort
	proc := exec.CommandContext(ctx, binary, server.URL, strconv.Itoa(port))
	proc.Env = append(os.Environ(), "SSL_CERT_FILE="+roots)
	p, err := startProbe(ctx, probeSpec{name: "tlsmemorycheck", cmd: proc, quit: "q", memory: memorySampled, executable: binary})
	if err != nil {
		return err
	}
	ready := false
	for !ready {
		line, err := p.line(ctx)
		if err != nil {
			break
		}
		fmt.Println(line)
		ready = strings.HasPrefix(line, "tlsmemorycheck ready ")
	}
	err = p.stop()
	if !ready {
		err = errors.Join(err, fmt.Errorf("control+4 DERP never became ready"))
	}
	return err
}
