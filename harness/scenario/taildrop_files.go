// Exercise streamed inboxes, conflict flags, Unicode and interrupted uploads.

package scenario

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"hash/adler32"
	"os"
	"path/filepath"
	"strings"

	"subscale/harness/sys"
)

func taildropMore(r scenarioRun) error {
	sender, receiver := r.nodes[0], r.nodes[1]
	for _, n := range r.nodes {
		out, err := taildropCLI(r.ctx, n, "", "file", "cp", "--targets")
		if err != nil {
			return err
		}
		r.record(fmt.Sprintf("node%d.targets", n.index), strings.TrimSpace(out))
	}
	files := []string{filepath.Join(sender.dir, "extra-a.txt"), filepath.Join(sender.dir, "extra-b.txt")}
	for i, file := range files {
		if err := os.WriteFile(file, []byte(fmt.Sprint(i)), 0600); err != nil {
			return err
		}
	}
	dir := filepath.Join(receiver.dir, "downloads")
	if err := os.WriteFile(filepath.Join(dir, "extra-a.txt"), []byte("old"), 0600); err != nil {
		return err
	}
	if _, err := taildropCLI(r.ctx, sender, "", "file", "cp", files[0], files[1], r.addresses[1]+":"); err != nil {
		return err
	}
	if _, err := taildropCLI(r.ctx, receiver, "", "file", "get", "--conflict=rename", dir); err != nil {
		return err
	}
	for _, name := range []string{"extra-a (1).txt", "extra-b.txt"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		r.record(name, string(data))
	}
	out, err := taildropCLI(r.ctx, sender, "", "file", "cp", "--verbose", files[0], r.addresses[1]+":")
	if err != nil {
		return err
	}
	r.record("verbose-cp", strings.Split(strings.TrimSpace(out), "\n"))
	stdout, stderr, code, err := receiver.cli(r.ctx, "file", "get", dir)
	if err != nil || code != 1 {
		return fail("conflict skip: exit=%d: %v", code, err)
	}
	r.record("conflict-skip", cliStreams{Stdout: stdout, Stderr: stderr, Exit: code})
	if _, err := taildropCLI(r.ctx, receiver, "", "file", "get", "--conflict=overwrite", dir); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(dir, "extra-a.txt"))
	if err != nil || string(data) != "0" {
		return fail("overwrite: %q: %v", data, err)
	}
	r.record("overwrite", string(data))
	if _, err := taildropCLI(r.ctx, sender, "unicode", "file", "cp", "--name=café🐱.txt", "-", r.addresses[1]+":"); err != nil {
		return err
	}
	if _, err := taildropCLI(r.ctx, receiver, "", "file", "get", dir); err != nil {
		return err
	}
	data, err = os.ReadFile(filepath.Join(dir, "café🐱.txt"))
	if err != nil || string(data) != "unicode" {
		return fail("Unicode filename: %q: %v", data, err)
	}
	r.record("unicode", string(data))
	return taildropLists(r, receiver)
}

func taildropLists(r scenarioRun, n *node) error {
	dirs, err := filepath.Glob(filepath.Join(n.dir, "files", "*"))
	if err != nil || len(dirs) != 1 {
		return fail("inbox directories: %v: %v", dirs, err)
	}
	status, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/files/missing.txt", "")
	sum := fmt.Sprintf("%x", adler32.Checksum([]byte(filepath.Join(dirs[0], "missing.txt"))))
	if err != nil || status != 500 || body != "open redacted."+sum+": no such file or directory\n" {
		return fail("missing inbox file: status=%d body=%q: %v", status, body, err)
	}
	r.record("missing-file", strings.ReplaceAll(body, sum, "<path-hash>"))
	for i := range 200 {
		name := fmt.Sprintf("list-%03d-%s.txt", i, strings.Repeat("x", 160))
		if err := os.WriteFile(filepath.Join(dirs[0], name), nil, 0600); err != nil {
			return err
		}
	}
	status, body, err = n.localAPIRequest(r.ctx, "GET", "/localapi/v0/files/", "")
	if err != nil || status != 200 || len(body) <= 32768 {
		return fail("streamed listing: status=%d bytes=%d: %v", status, len(body), err)
	}
	var files []struct {
		Name string
		Size int64
	}
	if err := json.Unmarshal([]byte(body), &files); err != nil || len(files) != 200 {
		return fail("streamed files: count=%d: %v", len(files), err)
	}
	for i, file := range files {
		if file.Size != 0 || file.Name != fmt.Sprintf("list-%03d-%s.txt", i, strings.Repeat("x", 160)) {
			return fail("streamed entry %d: %+v", i, file)
		}
	}
	r.record("streamed-inbox", fmt.Sprintf("%x", sha256.Sum256([]byte(body))))
	_, err = taildropCLI(r.ctx, n, "", "file", "get", "/dev/null")
	return err
}

func taildropResume(r scenarioRun) error {
	ports, _, err := peerAPIPorts(r.ctx, r.t, r.nodes[1])
	if err != nil {
		return err
	}
	out, err := sys.InNetns(r.ctx, r.nodes[0].netns(), "python3", "-c", taildropFilesProbe,
		r.addresses[1], fmt.Sprint(ports["peerapi4"])).CombinedOutput()
	if err != nil {
		return fail("partial resume: %s: %v", out, err)
	}
	r.record("partial-resume", strings.TrimSpace(string(out)))
	dir := filepath.Join(r.nodes[1].dir, "downloads")
	if _, err := taildropCLI(r.ctx, r.nodes[1], "", "file", "get", dir); err != nil {
		return err
	}
	got, err := os.ReadFile(filepath.Join(dir, "resume.txt"))
	if err != nil || !bytes.Equal(got, append(bytes.Repeat([]byte("r"), 70000), []byte("end")...)) {
		return fail("resumed file contents: %d bytes: %v", len(got), err)
	}
	return nil
}

//go:embed scripts/taildrop_files_probe.py
var taildropFilesProbe string
