// Compare the IPN bus notifications for a single LocalAPI Taildrop PUT.

package scenario

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/ipn"
)

func taildropBus(r scenarioRun, sender, receiver *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	peer, err := receiver.status(ctx)
	if err != nil {
		return err
	}
	open := func(n *node) (*http.Response, error) {
		return n.localAPIClient().stream(ctx, "GET", "/localapi/v0/watch-ipn-bus?mask=2", nil, nil, 0)
	}
	send, err := open(sender)
	if err != nil {
		return err
	}
	defer send.Body.Close()
	receive, err := open(receiver)
	if err != nil {
		return err
	}
	defer receive.Body.Close()
	const escapedName = "ipn%20bus.txt"
	upload, err := sender.localAPIClient().raw(ctx, net.Dialer{})
	if err != nil {
		return err
	}
	defer upload.Close()
	deadline, _ := ctx.Deadline()
	if err := upload.SetDeadline(deadline); err != nil {
		return err
	}
	const head = "PUT /localapi/v0/file-put/%s/%s HTTP/1.1\r\n" +
		"Host: local-tailscaled.sock\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
	if _, err := fmt.Fprintf(upload, head, peer.Self.ID, escapedName); err != nil {
		return err
	}
	sent, err := taildropBusEvents(send.Body, "OutgoingFiles", 3, func(i int) error {
		switch i {
		case 0:
			// Give the first body read its own progress notification.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1100 * time.Millisecond):
			}
			_, err := io.WriteString(upload, "b")
			return err
		case 1:
			_, err := io.WriteString(upload, "us")
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("node%d outgoing notifications: %w", sender.index, err)
	}
	result, err := http.ReadResponse(bufio.NewReader(upload), nil)
	if err != nil {
		return err
	}
	result.Body.Close()
	if result.StatusCode != http.StatusOK {
		return fail("watched upload: %s", result.Status)
	}
	got, err := taildropBusEvents(receive.Body, "IncomingFiles", 1, nil)
	if err != nil {
		return fmt.Errorf("node%d incoming notifications: %w", receiver.index, err)
	}
	r.record(fmt.Sprintf("node%d.OutgoingFiles", sender.index), sent)
	r.record(fmt.Sprintf("node%d.IncomingFiles", receiver.index), got)
	code, body, err := receiver.localAPIRequest(ctx, "DELETE", "/localapi/v0/files/"+escapedName, "")
	if err != nil || code != http.StatusNoContent {
		return fail("delete watched file: %d %s: %v", code, body, err)
	}
	state, err := os.ReadFile(filepath.Join(receiver.dir, "state"))
	if err != nil {
		return err
	}
	var store map[string]json.RawMessage
	if err := json.Unmarshal(state, &store); err != nil {
		return err
	}
	if marker := store["_taildrop-received"]; string(marker) != `"AQ=="` {
		return fail("node%d Taildrop state marker: %s", receiver.index, marker)
	}
	return nil
}

func taildropBusEvents(body io.Reader, field string, count int, step func(int) error) ([]map[string]any, error) {
	d := json.NewDecoder(body)
	var events []map[string]any
	id, start := "", ""
	for len(events) < count {
		var n map[string]json.RawMessage
		if err := d.Decode(&n); err != nil {
			return nil, err
		}
		if n[field] == nil {
			continue
		}
		var files []map[string]any
		if err := json.Unmarshal(n[field], &files); err != nil || len(files) != 1 {
			return nil, fail("%s: %s: %v", field, n[field], err)
		}
		file := files[0]
		started, _ := file["Started"].(string)
		if _, err := time.Parse(time.RFC3339Nano, started); err != nil {
			return nil, err
		}
		if start != "" && started != start {
			return nil, fail("transfer start changed from %s to %s", start, started)
		}
		start = started
		file["Started"] = "<time>"
		if field == "OutgoingFiles" {
			current, _ := file["ID"].(string)
			if _, err := hex.DecodeString(current); err != nil || len(current) != 30 || current != strings.ToLower(current) {
				return nil, fail("invalid transfer ID %q", current)
			}
			if id != "" && current != id {
				return nil, fail("transfer ID changed from %s to %s", id, current)
			}
			id = current
			// Transfer IDs are random even across two runs of the reference.
			file["ID"] = "<transfer>"
		}
		event := map[string]any{field: files}
		if waiting, ok := n["FilesWaiting"]; ok {
			event["FilesWaiting"] = waiting
		}
		if step != nil {
			if err := step(len(events)); err != nil {
				return nil, err
			}
		}
		events = append(events, event)
	}
	return events, nil
}

func taildropCheckFinished(body io.Reader, pending []ipn.OutgoingFile) error {
	d := json.NewDecoder(body)
	for len(pending) != 0 {
		var n ipn.Notify
		if err := d.Decode(&n); err != nil {
			return err
		}
		for _, file := range n.OutgoingFiles {
			if !file.Finished {
				continue
			}
			for i, want := range pending {
				if file.Name != want.Name {
					continue
				}
				if file.Sent != want.DeclaredSize || file.DeclaredSize != want.DeclaredSize ||
					!file.Succeeded || (want.ID != "" && (file.ID != want.ID || file.PeerID != want.PeerID)) {
					return fail("finished Taildrop transfer %+v, want %+v", file, want)
				}
				pending = append(pending[:i], pending[i+1:]...)
				break
			}
		}
	}
	return nil
}
