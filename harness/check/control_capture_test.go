package check

import (
	"net/http/httptest"
	"strings"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
)

func TestInterceptRejectsMalformedRequests(t *testing.T) {
	for _, tc := range []struct{ name, path, body string }{
		{"wrong type", "/machine/register", `{"NodeKey":42}`},
		{"unknown field", "/machine/map", `{"Hostinfos":{}}`},
		{"not JSON", "/machine/set-dns", `{`},
	} {
		c := newControlCapture()
		status, _, _ := c.intercept(httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body)))
		if status != 400 || len(c.raw) != 0 {
			t.Errorf("%s: intercept = %d with %d captured, want 400 and none", tc.name, status, len(c.raw))
		}
	}
}

func TestCompareControlCountsSentFields(t *testing.T) {
	c := newControlCapture()
	for _, body := range []string{
		`{"Version":1,"Stream":true}`, `{"Version":1}`, `{"Version":1,"Stream":false}`, `{"Version":1,"Stream":null}`,
	} {
		if status, _, msg := c.intercept(httptest.NewRequest("POST", "/machine/map", strings.NewReader(body))); status != 0 {
			t.Fatalf("intercept %s = %d %s", body, status, msg)
		}
	}
	if err := compareControl(c.maps[0], c.maps[1], normalizeMap); err == nil {
		t.Error("Stream true and absent compared equal")
	}
	if err := compareControl(c.maps[1], c.maps[2], normalizeMap); err == nil {
		t.Error("Stream absent and false compared equal")
	}
	if err := compareControl(c.maps[2], c.maps[3], normalizeMap); err == nil {
		t.Error("Stream false and null compared equal")
	}
}

func TestCompareRegisterHostinfoCountsSentFields(t *testing.T) {
	var want []captured[*tailcfg.Hostinfo]
	if err := appendCaptured(&want, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	var got []captured[tailcfg.RegisterRequest]
	for _, body := range []string{`{"Hostinfo":{}}`, `{"Hostinfo":{"ShieldsUp":false}}`} {
		if err := appendCaptured(&got, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := compareRegisterHostinfo(want[0], got[0]); err != nil {
		t.Fatal(err)
	}
	if err := compareRegisterHostinfo(want[0], got[1]); err == nil {
		t.Error("Hostinfo ShieldsUp absent and false compared equal")
	}
}

func TestHostinfoUpdateWithoutNode(t *testing.T) {
	s := &controlSession{tc: &testcontrol.Server{}, capture: newControlCapture()}
	body := `{"NodeKey":"` + s.nk.String() + `","OmitPeers":true,"Hostinfo":{"ShieldsUp":true}}`
	for range 2 {
		if status, _, msg := s.capture.intercept(httptest.NewRequest("POST", "/machine/map", strings.NewReader(body))); status != 0 {
			t.Fatalf("intercept = %d %s", status, msg)
		}
	}
	found, err := s.hostinfoUpdateObserved(0)
	if found || err == nil || !strings.Contains(err.Error(), "node") {
		t.Fatalf("hostinfoUpdateObserved = %v, %v, want missing node error", found, err)
	}
}
