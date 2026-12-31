// Prove Taildrop CLI and LocalAPI interoperability with bounded memory.

package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/ipn"
)

func init() {
	register(scenarioDef{name: "taildrop", nodes: 2, matrix: matrixPairings, run: bodyRun(withAddresses(taildrop))})
}

func taildropCLI(ctx context.Context, n *node, stdin string, args ...string) (string, error) {
	cmd := n.cliCommand(ctx, 0, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fail("node%d file %v: %v: %s", n.index, args, err, out)
	}
	return string(out), nil
}

func taildrop(r scenarioRun) error {
	nodes := r.nodes
	addresses := r.addresses
	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	r.ctx = ctx
	for i, n := range nodes {
		if err := sys.WaitFor(ctx, func() (bool, error) {
			out, _, code, err := n.cli(ctx, "file", "cp", "--targets")
			return code == 0 && strings.Contains(out, addresses[1-i]), err
		}); err != nil {
			return fmt.Errorf("waiting for node%d file targets: %w", i, err)
		}
	}
	for i, sender := range nodes {
		receiver := nodes[1-i]
		if err := taildropBus(r, sender, receiver); err != nil {
			return err
		}
		dir := filepath.Join(receiver.dir, "downloads")
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
		data := bytes.Repeat([]byte("Taildrop multi-megabyte streaming\n"), 100000)
		file := filepath.Join(sender.dir, "large.txt")
		if err := os.WriteFile(file, data, 0600); err != nil {
			return err
		}
		if err := taildropBulkCopy(ctx, sender, receiver, file, addresses[1-i]); err != nil {
			return err
		}
		out, err := taildropCLI(ctx, receiver, "", "file", "get", "--verbose", dir)
		if err != nil {
			return err
		}
		r.record(fmt.Sprintf("node%d.get", receiver.index), strings.TrimSpace(out))
		got, err := os.ReadFile(filepath.Join(dir, "large.txt"))
		if err != nil || !bytes.Equal(got, data) {
			return fail("large file mismatch: %v", err)
		}
		r.record(fmt.Sprintf("node%d.large-sha256", receiver.index), fmt.Sprintf("%x", sha256.Sum256(got)))
		if _, err := taildropCLI(ctx, sender, "stdin text\n", "file", "cp", "--name=stdin.txt", "-", addresses[1-i]+":"); err != nil {
			return err
		}
		if _, err := taildropCLI(ctx, receiver, "", "file", "get", dir); err != nil {
			return err
		}
		got, err = os.ReadFile(filepath.Join(dir, "stdin.txt"))
		if err != nil || string(got) != "stdin text\n" {
			return fail("stdin mismatch: %q: %v", got, err)
		}
		r.record(fmt.Sprintf("node%d.stdin", receiver.index), string(got))
		// Different data with one name must create a numbered inbox file.
		for _, text := range []string{"first", "second"} {
			if _, err := taildropCLI(ctx, sender, text, "file", "cp", "--name=conflict.txt", "-", addresses[1-i]+":"); err != nil {
				return err
			}
		}
		if _, err := taildropCLI(ctx, receiver, "", "file", "get", dir); err != nil {
			return err
		}
		for _, name := range []string{"conflict.txt", "conflict (1).txt"} {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			r.record(fmt.Sprintf("node%d.%s", receiver.index, name), string(got))
		}
		wait := receiver.cliCommand(ctx, 0, "file", "get", "--wait", dir)
		var output bytes.Buffer
		wait.Stdout, wait.Stderr = &output, &output
		if err := wait.Start(); err != nil {
			return err
		}
		if _, err := taildropCLI(ctx, sender, "wake", "file", "cp", "--name=wake.txt", "-", addresses[1-i]+":"); err != nil {
			return err
		}
		if err := wait.Wait(); err != nil {
			return fail("get --wait: %v: %s", err, output.String())
		}
		got, err = os.ReadFile(filepath.Join(dir, "wake.txt"))
		if err != nil || string(got) != "wake" {
			return fail("wait file: %q: %v", got, err)
		}
		r.record(fmt.Sprintf("node%d.wait", receiver.index), string(got))
	}
	// After taildropBus, which needs a sender without earlier transfers.
	if err := taildropWatch(r); err != nil {
		return err
	}
	for _, step := range []func(scenarioRun) error{
		taildropCLIProbes, taildropMore, taildropResume, taildropMultipart, taildropAutoResume, taildropDenied, taildropTargetJSON,
	} {
		if err := step(r); err != nil {
			return err
		}
	}
	return nil
}

func taildropDenied(r scenarioRun) error {
	_, senderKey, err := peerAPIPorts(r.ctx, r.t, r.nodes[0])
	if err != nil {
		return err
	}
	ports, _, err := peerAPIPorts(r.ctx, r.t, r.nodes[1])
	if err != nil {
		return err
	}
	peer := r.t.control.Node(senderKey)
	peer.Tags = []string{"tag:blocked"}
	r.t.control.UpdateNode(peer)
	if err := sys.WaitFor(r.ctx, func() (bool, error) {
		status, body, err := r.nodes[1].localAPIRequest(r.ctx, "GET", fmt.Sprintf("/localapi/v0/peer-by-id?id=%d", peer.ID), "")
		if err != nil || status != 200 {
			return false, err
		}
		if !strings.Contains(body, "tag:blocked") {
			return false, nil
		}
		return true, nil
	}); err != nil {
		return err
	}
	out, err := sys.InNetns(r.ctx, r.nodes[0].netns(), "python3", "-c", taildropDeniedProbe,
		r.addresses[1], fmt.Sprint(ports["peerapi4"])).CombinedOutput()
	if err != nil || string(out) != "403\nTaildrop disabled; no storage directory\n" {
		return fail("unauthorized sender: %q: %v", out, err)
	}
	r.record("unauthorized-sender", string(out))
	return nil
}

//go:embed scripts/taildrop_denied_probe.py
var taildropDeniedProbe string

func taildropWatch(r scenarioRun) error {
	sender, receiver := r.nodes[1], r.nodes[0]
	const payload = "watch me"
	send := func(name string) func() error {
		return func() error {
			_, err := taildropCLI(r.ctx, sender, payload, "file", "cp", "--name="+name, "-", r.addresses[0]+":")
			return err
		}
	}
	if err := recordLiveNotify(r, sender, 0, "taildrop.outgoing", send("outgoing.txt"), func(msg ipn.Notify) any {
		for _, file := range msg.OutgoingFiles {
			if file.Name == "outgoing.txt" && file.Finished {
				return map[string]any{"sent": file.Sent, "succeeded": file.Succeeded,
					"declared": file.DeclaredSize, "identified": file.ID != "" && file.PeerID != ""}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	err := recordLiveNotify(r, receiver, 0, "taildrop.incoming", send("incoming.txt"), func(msg ipn.Notify) any {
		//lint:ignore SA1019 The comparison exercises the pinned wire field.
		for _, file := range msg.IncomingFiles {
			if file.Name == "incoming.txt" && file.Done {
				//lint:ignore SA1019 The comparison exercises the pinned wire field.
				waiting := msg.FilesWaiting != nil
				return map[string]any{"received": file.Received, "declared": file.DeclaredSize, "waiting": waiting}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, name := range []string{"outgoing.txt", "incoming.txt"} {
		code, out, err := receiver.localAPIRequest(r.ctx, "DELETE", "/localapi/v0/files/"+name, "")
		if err != nil || code != 204 {
			return fmt.Errorf("delete watch fixture %s: %d %s %v", name, code, out, err)
		}
	}
	return nil
}
