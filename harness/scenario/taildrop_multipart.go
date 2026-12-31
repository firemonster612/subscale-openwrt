// Exercise the LocalAPI multipart POST against both implementations.

package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/textproto"
	"strings"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

const taildropBoundary = "taildrop-boundary"

type taildropPart struct {
	name, data string
	size       int64
}

func taildropMultipart(r scenarioRun) error {
	sender, receiver := r.nodes[0], r.nodes[1]
	_, key, err := peerAPIPorts(r.ctx, r.t, receiver)
	if err != nil {
		return err
	}
	peer := r.t.control.Node(key).StableID
	path := "/localapi/v0/file-put/" + string(peer)
	binary := strings.Repeat("line\r\n--taildrop-boundary-not-a-delimiter\x00\n", 333)
	large, err := taildropLargeManifest(peer)
	if err != nil {
		return err
	}
	cases := []struct {
		label, manifest, body string
		status                int
		parts                 []taildropPart
		readErr               error
		// Pause for a second after the last part's declared bytes.
		pause bool
	}{
		// The reference keeps the first PeerAPI Content-Length and its final
		// Write rejects the combined responses. The files still reach the inbox.
		{"valid", "", "", 200, []taildropPart{
			{"post-first", "café", 5}, {"post-second", binary, int64(len(binary))}, {"post-third", "", 0},
		}, io.ErrUnexpectedEOF, false},
		{"manifest", "[{]", "invalid manifest: invalid character ']' looking for beginning of object key string\n", 400, nil, nil, false},
		{"short", "", "{}\n", 502, []taildropPart{
			{"post-before-short", "OK", 2}, {"post-short", "short", 9}, {"post-after-short", "later", 5},
		}, nil, false},
		// A part longer than declared: the peer keeps the declared prefix. Sent at
		// once, the extra byte fails the relay; sent after the peer's reply, it does not.
		{"long", "", "", 502, []taildropPart{{"post-long", "ab", 1}}, nil, false},
		{"long-paused", "", "{}\n", 200, []taildropPart{{"post-long-paused", "ab", 1}}, nil, true},
		{"large-manifest", large, "{}\n", 200, []taildropPart{{"post-large", "big", 3}}, nil, false},
	}
	watch, err := sender.localAPIClient().stream(r.ctx, "GET", "/localapi/v0/watch-ipn-bus?mask=2", nil, nil, 30*time.Second)
	if err != nil {
		return err
	}
	defer watch.Body.Close()
	var failures []error
	for _, tc := range cases {
		body, err := taildropPostBody(tc.manifest, taildropManifest(peer, tc.parts), tc.parts)
		if err != nil {
			return err
		}
		var reader io.Reader = bytes.NewReader(body)
		if tc.pause {
			last := tc.parts[len(tc.parts)-1]
			reader = taildropPaused(body, bytes.LastIndex(body, []byte(last.data))+int(last.size))
		}
		code, got, err := taildropSend(r, sender, path, reader)
		if !errors.Is(err, tc.readErr) || code != tc.status || got != tc.body {
			failures = append(failures, fail("multipart %s: status=%d body=%q, want %d %q: %v",
				tc.label, code, got, tc.status, tc.body, err))
			continue
		}
		r.record("multipart."+tc.label, fmt.Sprintf("%d %q %v", code, got, err))
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if err := taildropCheckFinished(watch.Body, taildropManifest(peer, cases[0].parts)); err != nil {
		return fmt.Errorf("multipart progress: %w", err)
	}
	delivered := append(cases[0].parts, cases[2].parts[0], cases[3].parts[0], cases[4].parts[0], cases[5].parts[0])
	for _, part := range delivered {
		want := part.data[:min(len(part.data), int(part.size))]
		code, got, err := receiver.localAPIRequest(r.ctx, "GET", "/localapi/v0/files/"+part.name, "")
		if err != nil || code != 200 || got != want {
			return fail("multipart file %s: status=%d length=%d: %v", part.name, code, len(got), err)
		}
	}
	for _, part := range cases[2].parts[1:] {
		code, _, err := receiver.localAPIRequest(r.ctx, "GET", "/localapi/v0/files/"+part.name, "")
		if err != nil || code != 500 {
			return fail("multipart stopped at short file: %s status=%d: %v", part.name, code, err)
		}
	}
	return taildropManifestOrder(r, sender, path, peer)
}

// taildropLargeManifest lists post-large and 63 files that are never sent, each
// with a 180-byte name: more than the old 8 KiB manifest index held.
func taildropLargeManifest(peer tailcfg.StableNodeID) (string, error) {
	files := taildropManifest(peer, []taildropPart{{"post-large", "big", 3}})
	for i := 0; i < 63; i++ {
		files = append(files, ipn.OutgoingFile{
			ID: fmt.Sprintf("transfer-unsent-%02d", i), PeerID: peer,
			Name: fmt.Sprintf("%s-%02d", strings.Repeat("n", 177), i), DeclaredSize: 1,
		})
	}
	encoded, err := json.Marshal(files)
	return string(encoded), err
}

// taildropManifestOrder checks when a POST's manifest entries reach the IPN bus. The
// reference sends the first as soon as the manifest JSON is decoded, before its MIME
// delimiter, and the rest with the next part's start.
func taildropManifestOrder(r scenarioRun, sender *node, path string, peer tailcfg.StableNodeID) error {
	parts := []taildropPart{{"order-first", "1", 1}, {"order-second", "2", 1}}
	body, err := taildropPostBody("", taildropManifest(peer, parts), parts[:1])
	if err != nil {
		return err
	}
	watch, err := sender.localAPIClient().stream(r.ctx, "GET", "/localapi/v0/watch-ipn-bus?mask=2", nil, nil, 30*time.Second)
	if err != nil {
		return err
	}
	defer watch.Body.Close()
	notes := make(chan string, 64)
	go taildropOrderNotes(watch.Body, notes)
	reader, writer := io.Pipe()
	sent := make(chan error, 1)
	go func() {
		code, _, err := taildropSend(r, sender, path, reader)
		if err == nil && code != 200 {
			err = fmt.Errorf("status %d", code)
		}
		sent <- err
	}()
	split := bytes.IndexByte(body, ']') + 1
	writer.Write(body[:split])
	var seen []string
	for len(seen) == 0 || !strings.Contains(seen[len(seen)-1], "order-first started finished") {
		select {
		case note := <-notes:
			seen = append(seen, note)
		case <-time.After(5 * time.Second):
			writer.Close()
			return fail("manifest order: notifications %q", seen)
		}
		if len(seen) == 1 {
			if seen[0] != "order-first" {
				return fail("manifest order: first notification %q", seen[0])
			}
			writer.Write(body[split:])
			writer.Close()
		}
	}
	if err := <-sent; err != nil {
		return fail("manifest order POST: %v", err)
	}
	r.record("multipart.manifest-order", strings.Join(seen, " | "))
	return nil
}

// taildropOrderNotes sends each notification's order-* transfers as one line.
func taildropOrderNotes(body io.Reader, notes chan<- string) {
	d := json.NewDecoder(body)
	for {
		var n ipn.Notify
		if d.Decode(&n) != nil {
			return
		}
		var files []string
		for _, f := range n.OutgoingFiles {
			name, ok := strings.CutPrefix(f.ID, "transfer-")
			if !ok || !strings.HasPrefix(name, "order-") {
				continue
			}
			if !f.Started.IsZero() {
				name += " started"
			}
			if f.Finished {
				name += " finished"
			}
			files = append(files, name)
		}
		if len(files) != 0 {
			notes <- strings.Join(files, ", ")
		}
	}
}

func taildropManifest(peer tailcfg.StableNodeID, parts []taildropPart) []ipn.OutgoingFile {
	files := make([]ipn.OutgoingFile, 0, len(parts))
	for _, part := range parts {
		files = append(files, ipn.OutgoingFile{
			ID: "transfer-" + part.name, PeerID: peer, Name: part.name, DeclaredSize: part.size,
		})
	}
	return files
}

func taildropPostBody(manifest string, files []ipn.OutgoingFile, parts []taildropPart) ([]byte, error) {
	var buf bytes.Buffer
	m := multipart.NewWriter(&buf)
	if err := m.SetBoundary(taildropBoundary); err != nil {
		return nil, err
	}
	first, err := m.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/json"}})
	if err != nil {
		return nil, err
	}
	if manifest == "" {
		encoded, err := json.Marshal(files)
		if err != nil {
			return nil, err
		}
		manifest = string(encoded)
	}
	if _, err := io.WriteString(first, manifest); err != nil {
		return nil, err
	}
	for _, p := range parts {
		if err := writeTaildropPostPart(m, p); err != nil {
			return nil, err
		}
	}
	if err := m.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// taildropPaused sends body in two writes a second apart, split at offset.
func taildropPaused(body []byte, offset int) io.Reader {
	reader, writer := io.Pipe()
	go func() {
		writer.Write(body[:offset])
		// Give the peer one second of real time to acknowledge the declared prefix.
		time.Sleep(time.Second)
		writer.Write(body[offset:])
		writer.Close()
	}()
	return reader
}

func taildropSend(r scenarioRun, sender *node, path string, body io.Reader) (int, string, error) {
	headers := http.Header{
		"Content-Type": {"multipart/form-data; boundary=" + taildropBoundary}, "Connection": {"close"},
	}
	res, err := sender.localAPIClient().stream(r.ctx, "POST", path, body, headers, 5*time.Second)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	got, err := io.ReadAll(res.Body)
	return res.StatusCode, string(got), err
}

func writeTaildropPostPart(m *multipart.Writer, p taildropPart) error {
	if p.name == "post-first" {
		part, err := m.CreatePart(textproto.MIMEHeader{
			"Content-Disposition":       {`attachment; filename="../post-first"`},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return err
		}
		encoded := quotedprintable.NewWriter(part)
		if _, err := io.WriteString(encoded, p.data); err != nil {
			return err
		}
		return encoded.Close()
	}
	part, err := m.CreateFormFile("file", p.name)
	if err != nil {
		return err
	}
	_, err = io.WriteString(part, p.data)
	return err
}
