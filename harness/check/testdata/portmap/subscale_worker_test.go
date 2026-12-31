// Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause
// Run the C mapper or Go's client as a worker in the client namespace and normalize captures.
package portmapper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"subscale/harness/sys"
)

// portmapEnv is what portmapcheck and portmapTestStart pass these tests through the
// environment, read once. ns is empty outside the harness.
var portmapEnv = struct {
	ns        string // SUBSCALE_PORTMAP_NS: the client namespace mappers and daemons run in
	artifacts string // SUBSCALE_PORTMAP_ARTIFACTS: where captures and daemon logs go
	worker    bool   // SUBSCALE_PORTMAP_WORKER: this process is the reference mapper worker
}{
	ns:        os.Getenv("SUBSCALE_PORTMAP_NS"),
	artifacts: os.Getenv("SUBSCALE_PORTMAP_ARTIFACTS"),
	worker:    os.Getenv("SUBSCALE_PORTMAP_WORKER") != "",
}

// portmapTestInClient runs argv in the client namespace.
func portmapTestInClient(argv ...string) *exec.Cmd {
	return sys.InNetns(context.Background(), portmapEnv.ns, argv...)
}

type portmapTestWorker struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	lines  chan string
	stderr bytes.Buffer
}

func portmapTestBinary() string {
	return sys.NativeBinary("portmapcheck")
}
func portmapTestStart(t *testing.T, reference bool, options ...string) *portmapTestWorker {
	t.Helper()
	argv := append([]string{portmapTestBinary()}, options...)
	if reference {
		argv = []string{os.Args[0], "-test.run=^TestSubscalePortmapReference$", "-test.v"}
	}
	w := &portmapTestWorker{cmd: portmapTestInClient(argv...), lines: make(chan string, 64)}
	if reference {
		w.cmd.Env = append(os.Environ(), "SUBSCALE_PORTMAP_WORKER=1")
	}
	var err error
	w.input, err = w.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	w.cmd.Stderr = &w.stderr
	if err = w.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			w.lines <- s.Text()
		}
		close(w.lines)
	}()
	t.Cleanup(func() {
		w.input.Close()
		if w.cmd.ProcessState == nil {
			w.cmd.Process.Kill()
			w.cmd.Wait()
		}
	})
	return w
}
func (w *portmapTestWorker) line(t *testing.T, prefix string) string {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case line, ok := <-w.lines:
			if !ok {
				t.Fatalf("worker ended awaiting %s: %s", prefix, w.stderr.String())
			}
			t.Log(line)
			if strings.HasPrefix(line, prefix) {
				return line
			}
			if strings.HasPrefix(line, "ERROR") {
				t.Fatalf("mapper: %s", line)
			}
		case <-timer.C:
			t.Fatalf("timeout awaiting %s", prefix)
		}
	}
}

// stop quits the worker and fails t unless it exits cleanly.
func (w *portmapTestWorker) stop(t *testing.T) {
	t.Helper()
	fmt.Fprintln(w.input, "q")
	w.line(t, "STOPPED")
	w.input.Close()
	if err := w.cmd.Wait(); err != nil {
		t.Fatalf("worker: %v %s", err, w.stderr.String())
	}
}

// portmapTestIP runs ip(8) and fails t if it fails.
func portmapTestIP(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v %s", args, err, out)
	}
}

func portmapTestNormalize(t *testing.T, capture []string) []string {
	t.Helper()
	var out, ssdp []string
	var nonce []byte
	for _, s := range capture {
		if strings.HasPrefix(s, "UDP ") {
			b, err := hex.DecodeString(s[4:])
			if err != nil {
				t.Fatal(err)
			}
			if len(b) == 60 && b[0] == 2 {
				if nonce == nil {
					nonce = append([]byte(nil), b[24:36]...)
				} else if !bytes.Equal(nonce, b[24:36]) {
					t.Fatal("PCP renewal/delete changed nonce")
				}
				clear(b[24:36])
			}
			s = "UDP " + hex.EncodeToString(b)
			if bytes.HasPrefix(b, []byte("M-SEARCH ")) {
				ssdp = append(ssdp, s)
				continue
			}
		} else {
			// External ports are random for the first UPnP mapping. Compare
			// all other SOAP bytes, and assert non-wildcard ports separately.
			begin := strings.Index(s, "<NewExternalPort>")
			if begin >= 0 {
				begin += len("<NewExternalPort>")
				end := strings.Index(s[begin:], "</NewExternalPort>") + begin
				value, err := strconv.Atoi(s[begin:end])
				if err != nil || value < 1024 {
					t.Fatalf("unsafe UPnP port: %s", s)
				}
				s = s[:begin] + "RANDOM" + s[end:]
			}
			if !strings.Contains(s, "<?xml") {
				t.Fatalf("missing SOAP body: %s", s)
			}
			if err := xml.Unmarshal([]byte(s[strings.Index(s, "<?xml"):]), new(any)); err != nil {
				t.Fatal(err)
			}
		}
		// Multicast isn't consumed by the upstream fixture. Unicast SSDP and
		// PCP/PMP discovery packets are captured at its actual read boundary.
		out = append(out, s)
	}
	return append(out, ssdp...)
}
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
