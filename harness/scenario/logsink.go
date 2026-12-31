// The harness log sink: a logtail server for TS_LOG_TARGET. It keeps each upload's URL,
// headers and envelope keys, decoding zstd bodies, and never keeps log text.

package scenario

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"subscale/harness/sys"
	"sync"
	"time"

	"tailscale.com/util/zstdframe"
)

type logUpload struct {
	Method, Path string
	Header       http.Header
	Decoded      int  // body length after zstd decoding
	Valid        bool // the body is a JSON array of objects
	Entries      []logEntry
	copyID       string
	received     time.Time
	audit        []json.RawMessage
}

// logEntry is one envelope without its text: its member names, its logtail metadata,
// whether the text ends a line, and whether "v" and "metrics" are well formed.
type logEntry struct {
	Keys, LogtailKeys []string
	ClientTime        string
	ProcID, ProcSeq   uint64
	HasText, Newline  bool
	BadV, BadMetrics  bool
	probe             string
}

type logSink struct {
	url     string
	mu      sync.Mutex
	uploads []logUpload
}

func startLogSink(t *topology) (*logSink, error) {
	ln, err := net.Listen("tcp4", bridgeIP+":0")
	if err != nil {
		return nil, err
	}
	s := &logSink{url: "http://" + ln.Addr().String()}
	server := &http.Server{Handler: s}
	go server.Serve(ln)
	t.cleanup = append(t.cleanup, func() { server.Close() })
	return s, nil
}

func (s *logSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	u := logUpload{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), received: time.Now()}
	if err == nil && r.Header.Get("Content-Encoding") == "zstd" {
		body, err = zstdframe.AppendDecode(nil, body)
	}
	var objects []map[string]json.RawMessage
	u.Decoded, u.Valid = len(body), err == nil && json.Unmarshal(body, &objects) == nil
	if strings.HasPrefix(u.Path, "/c/tailtraffic.log.tailscale.io/") {
		u.copyID = r.URL.Query().Get("copyId")
		u.Valid = u.Valid && json.Unmarshal(body, &u.audit) == nil
	}
	for _, o := range objects {
		entry, err := envelope(o)
		if err != nil {
			u.Valid = false
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		u.Entries = append(u.Entries, entry)
	}
	s.mu.Lock()
	s.uploads = append(s.uploads, u)
	s.mu.Unlock()
}

func envelope(o map[string]json.RawMessage) (logEntry, error) {
	var e logEntry
	var meta map[string]json.RawMessage
	var text, metrics string
	var v int
	if raw := o["logtail"]; raw != nil {
		if err := json.Unmarshal(raw, &meta); err != nil {
			return e, fmt.Errorf("logtail metadata: %w", err)
		}
	}
	for _, field := range []struct {
		name  string
		value any
	}{{"client_time", &e.ClientTime}, {"proc_id", &e.ProcID}, {"proc_seq", &e.ProcSeq}} {
		if raw := meta[field.name]; raw != nil {
			if err := json.Unmarshal(raw, field.value); err != nil {
				return e, fmt.Errorf("logtail metadata %s: %w", field.name, err)
			}
		}
	}
	e.Keys, e.LogtailKeys = sortedKeys(o), sortedKeys(meta)
	_, e.HasText = o["text"]
	e.Newline = json.Unmarshal(o["text"], &text) == nil && strings.HasSuffix(text, "\n")
	switch {
	case text == logtailStarted, text == logtailProbe:
		e.probe = text
	case strings.HasPrefix(text, logtailWake):
		e.probe = logtailWake
	}
	e.BadV = o["v"] != nil && (json.Unmarshal(o["v"], &v) != nil || v < 1 || v > 9)
	e.BadMetrics = o["metrics"] != nil && (json.Unmarshal(o["metrics"], &metrics) != nil || !metricsDelta(metrics))
	return e, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// metricsDelta parses clientmetric's N, S and I records of hex varints.
func metricsDelta(s string) bool {
	varint := func() (int, bool) {
		n, shift := 0, 0
		for len(s) >= 2 && shift < 64 {
			d, err := hex.DecodeString(s[:2])
			if err != nil {
				return 0, false
			}
			b := d[0]
			s, n, shift = s[2:], n|int(b&0x7f)<<shift, shift+7
			if b < 0x80 {
				return n, true
			}
		}
		return 0, false
	}
	for s != "" {
		kind := s[0]
		s = s[1:]
		n, ok := varint()
		switch {
		case !ok:
			return false
		case kind == 'N' && n >= 0 && n/2 <= len(s):
			s = s[n/2:] // zigzag length
		case kind == 'S' || kind == 'I':
			if _, ok := varint(); !ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// since returns the uploads received after the first n, waiting up to d for at least one.
func (s *logSink) since(ctx context.Context, n int, d time.Duration) []logUpload {
	wait, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var got []logUpload
	_ = sys.WaitForDelay(wait, func() (bool, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		got = append([]logUpload(nil), s.uploads[n:]...)
		return len(got) > 0, nil
	}, 100*time.Millisecond)
	return got
}

func (s *logSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.uploads)
}
