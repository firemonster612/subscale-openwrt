package scenario

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogSinkMetadata(t *testing.T) {
	for _, test := range []struct {
		name, body string
		valid      bool
	}{
		{"absent", `[{"text":"line"}]`, true},
		{"wrong type", `[{"logtail":{"proc_seq":"1"}}]`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			sink := &logSink{}
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.body))
			sink.ServeHTTP(httptest.NewRecorder(), request)
			uploads := sink.since(t.Context(), 0, 0)
			if len(uploads) != 1 || uploads[0].Valid != test.valid {
				t.Fatalf("uploads = %+v, want one upload with Valid = %t", uploads, test.valid)
			}
		})
	}
}
