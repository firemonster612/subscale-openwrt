// Verify the offset and contents of an automatic Taildrop retry.

package scenario

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/ipn"

	"subscale/harness/sys"
)

//go:embed scripts/taildrop_auto_resume.py
var taildropAutoResumeProbe string

const taildropRetrySize = 3 << 20

func taildropAutoResume(r scenarioRun) error {
	for i, sender := range r.nodes {
		if sender.userspace {
			// The wire probe reads the sending daemon's TUN.
			continue
		}
		receiver := r.nodes[1-i]
		ports, _, err := peerAPIPorts(r.ctx, r.t, receiver)
		if err != nil {
			return err
		}
		address, port := r.addresses[1-i], fmt.Sprint(ports["peerapi4"])
		for _, retry := range []struct {
			name   string
			offset int
		}{{"matching.txt", 2*65536 + 123}, {"changed.txt", 2 * 65536}} {
			path := filepath.Join(sender.dir, retry.name)
			data := bytes.Repeat([]byte("a"), taildropRetrySize)
			if err := os.WriteFile(path, data, 0600); err != nil {
				return err
			}
			probe := func(mode string) *exec.Cmd {
				return sys.InNetns(r.ctx, sender.netns(), "python3", "-u", "-c", taildropAutoResumeProbe,
					mode, address, port, retry.name)
			}
			if out, err := probe("interrupt").CombinedOutput(); err != nil {
				return fail("interrupt %s: %v: %s", retry.name, err, out)
			}
			if err := taildropCheckRetry(r, sender, probe("capture"), path, address,
				retry.offset); err != nil {
				return err
			}
			dir := filepath.Join(receiver.dir, "downloads")
			if _, err := taildropCLI(r.ctx, receiver, "", "file", "get", dir); err != nil {
				return err
			}
			got, err := os.ReadFile(filepath.Join(dir, retry.name))
			if err != nil || !bytes.Equal(got, data) {
				return fail("automatic resume %s: %d bytes: %v", retry.name, len(got), err)
			}
			r.record(fmt.Sprintf("node%d.resume-%s", i, retry.name), fmt.Sprintf("%d+%d", retry.offset, taildropRetrySize-retry.offset))
		}
	}
	return nil
}

func taildropCheckRetry(r scenarioRun, sender *node, capture *exec.Cmd, path, address string, offset int) error {
	_, lines, stop, err := startReady(capture)
	if err != nil {
		return err
	}
	defer stop()
	bus, err := sender.localAPIClient().stream(r.ctx, "GET", "/localapi/v0/watch-ipn-bus?mask=2", nil, nil, 10*time.Second)
	if err != nil {
		return err
	}
	defer bus.Body.Close()
	if err := taildropBulkCopy(r.ctx, sender, r.nodes[1-sender.index], path, address); err != nil {
		return err
	}
	want := fmt.Sprintf("bytes=%d- %d", offset, taildropRetrySize-offset)
	wire, err := lines.ReadString('\n')
	if err != nil || strings.TrimSpace(wire) != want {
		return fail("automatic resume %s: wire Range and Content-Length %q, want %q: %v", path, wire, want, err)
	}
	return taildropCheckFinished(bus.Body, []ipn.OutgoingFile{{Name: filepath.Base(path), DeclaredSize: taildropRetrySize}})
}
