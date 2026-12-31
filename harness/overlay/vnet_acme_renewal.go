// The fake CA's renewal extensions that cert-renew drives: short lifetimes, ARI windows,
// tls-alpn-01 and outages, with a CA-side event log naming certificates by issue order.
package vnet

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"
)

// acmeRenewal numbers issued certificates from 1 and logs CA-side events by those numbers.
type acmeRenewal struct {
	lifetime   time.Duration
	validate   func(domain string) (der []byte, proto string, err error)
	issued     int
	windows    map[int]ARIWindow // by certificate number
	windowEnds map[int]time.Time // of the last window answered, by certificate number
	ids        map[string]int    // ARI CertID to certificate number
	serials    map[string]int    // leaf serial to certificate number
	seen       map[string]bool
	failOrders int
	failALPN   int
	events     []ACMEEvent
}

// ACMEEvent is one CA-side step, named by certificate numbers rather than serials.
type ACMEEvent struct {
	At   time.Time
	Text string
}

// ARIWindow places the renewal window the CA answers for a certificate, relative to the
// lookup. Both daemons look it up once per certificate and process, then compare it with
// their own clocks on each TLS handshake, so the scenario chooses it before the lookup.
type ARIWindow int

const (
	// ARILater, the default, opens the window a day after the lookup.
	ARILater ARIWindow = iota
	// ARISoon opens it ariLead after the lookup: the check that looked it up never finds
	// it open, and the first handshake after WindowEnd does.
	ARISoon
	// ARIPassed answers a window that has already closed, for a start-up check.
	ARIPassed
)

// ariLead covers our daemon deciding on whole seconds just after its lookup, and one
// harness probe that started before the lookup was logged.
const ariLead = 3 * time.Second

var ariStart = [...]time.Duration{ARILater: 24 * time.Hour, ARISoon: ariLead, ARIPassed: -2 * time.Second}

func (r *acmeRenewal) log(text string) { r.events = append(r.events, ACMEEvent{time.Now(), text}) }

// EnableRenewal issues certificates valid for lifetime, answers ARI with ARILater windows
// until SetARIWindow says otherwise, offers tls-alpn-01 and checks it with validate.
func (s *UTSACME) EnableRenewal(lifetime time.Duration, validate func(string) ([]byte, string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renew = &acmeRenewal{lifetime: lifetime, validate: validate,
		ids: map[string]int{}, serials: map[string]int{}, seen: map[string]bool{},
		windows: map[int]ARIWindow{}, windowEnds: map[int]time.Time{}}
}

// FailOrders answers the next n newOrder requests with 503; FailALPN refuses the next n
// tls-alpn-01 validations.
func (s *UTSACME) FailOrders(n int) { s.mu.Lock(); s.renew.failOrders = n; s.mu.Unlock() }
func (s *UTSACME) FailALPN(n int)   { s.mu.Lock(); s.renew.failALPN = n; s.mu.Unlock() }

// Events returns and clears the CA-side event log.
func (s *UTSACME) Events() []ACMEEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.renew.events
	s.renew.events = nil
	return e
}

// CertNumber names a served leaf by its issue order, or 0 when this CA did not issue it.
func (s *UTSACME) CertNumber(der []byte) int {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.renew.serials[cert.SerialNumber.String()]
}

// SetARIWindow places the window of later ARI answers for certificate n, issued or not.
func (s *UTSACME) SetARIWindow(n int, w ARIWindow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renew.windows[n] = w
}

// WindowEnd reports when the window last answered for certificate n closes.
func (s *UTSACME) WindowEnd(n int) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.renew.windowEnds[n]
}

func ariID(cert *x509.Certificate) string {
	raw := base64.RawURLEncoding
	return raw.EncodeToString(cert.AuthorityKeyId) + "." + raw.EncodeToString(cert.SerialNumber.Bytes())
}
func (r *acmeRenewal) name(id string) string {
	if id == "" {
		return "none"
	}
	if n := r.ids[id]; n > 0 {
		return fmt.Sprintf("cert%d", n)
	}
	return "unknown"
}

// reissueLocked gives each new certificate the renewal lifetime and a number.
func (s *UTSACME) reissueLocked() error {
	s.ca.mu.Lock()
	defer s.ca.mu.Unlock()
	for id, chain := range s.ca.certsPEM {
		if s.renew.seen[id] {
			continue
		}
		now := time.Now()
		chain, leaf, err := s.resign(chain, now.Add(-time.Minute), now.Add(s.renew.lifetime))
		if err != nil {
			return err
		}
		s.renew.seen[id] = true
		s.ca.certsPEM[id] = chain
		s.renew.issued++
		s.renew.ids[ariID(leaf)] = s.renew.issued
		s.renew.serials[leaf.SerialNumber.String()] = s.renew.issued
	}
	return nil
}

func jwsPayload(data []byte, v any) error {
	var j struct{ Payload string }
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}
	payload, err := base64.RawURLEncoding.DecodeString(j.Payload)
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}

// renewRequest answers requests that only the renewal extensions serve.
func (s *UTSACME) renewRequest(w http.ResponseWriter, r *http.Request, data []byte) bool {
	path := r.URL.Path
	switch {
	case r.Method == "GET" && path == "/directory":
		base := s.ca.baseURL
		writeACMEJSON(w, http.StatusOK, map[string]string{"newNonce": base + "/new-nonce", "newAccount": base + "/new-account",
			"newOrder": base + "/new-order", "revokeCert": base + "/revoke-cert", "renewalInfo": base + "/renewal-info/"})
	case r.Method == "GET" && strings.HasPrefix(path, "/renewal-info/"):
		n := s.renew.ids[strings.TrimPrefix(path, "/renewal-info/")]
		if n == 0 {
			http.NotFound(w, r)
			return true
		}
		s.renew.log(fmt.Sprintf("renewal-info cert%d", n))
		start := time.Now().Add(ariStart[s.renew.windows[n]])
		end := start.Add(time.Second)
		s.renew.windowEnds[n] = end
		writeACMEJSON(w, http.StatusOK, map[string]any{"suggestedWindow": map[string]time.Time{"start": start, "end": end}})
	case r.Method == "POST" && path == "/new-order" && s.renew.failOrders > 0:
		var req struct{ Replaces string }
		_ = jwsPayload(data, &req)
		s.renew.failOrders--
		s.renew.log("new-order replaces=" + s.renew.name(req.Replaces) + " failed")
		writeACMEProblemType(w, http.StatusServiceUnavailable, "serverInternal", "harness outage")
	case r.Method == "POST" && strings.HasPrefix(path, "/alpn-challenge/"):
		s.acceptALPN(w, strings.TrimPrefix(path, "/alpn-challenge/"))
	default:
		return false
	}
	return true
}

var idACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// acceptALPN validates tls-alpn-01 as RFC 8737 asks: acme-tls/1, the SAN and the digest.
func (s *UTSACME) acceptALPN(w http.ResponseWriter, id string) {
	s.ca.mu.Lock()
	az := s.ca.authzs[id]
	s.ca.mu.Unlock()
	if az == nil {
		http.Error(w, "unknown authorization", http.StatusNotFound)
		return
	}
	digest := sha256.Sum256([]byte(s.keyAuthorization(az.challenge.Token)))
	err := errors.New("refused by harness")
	if s.renew.failALPN > 0 {
		s.renew.failALPN--
	} else {
		err = checkALPN(s.renew.validate, az.identifier.Value, digest[:])
	}
	if err != nil {
		s.renew.log("accept tls-alpn-01 failed")
		writeACMEProblemType(w, http.StatusForbidden, "unauthorized", err.Error())
		return
	}
	s.ca.mu.Lock()
	az.status, az.challenge.Status = "valid", "valid"
	s.ca.updateOrdersLocked()
	s.ca.mu.Unlock()
	s.renew.log("accept tls-alpn-01 ok")
	writeACMEJSON(w, http.StatusOK, s.alpnChallenge(id, az))
}
func checkALPN(validate func(string) ([]byte, string, error), domain string, digest []byte) error {
	der, proto, err := validate(domain)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if proto != "acme-tls/1" || !slices.Equal(cert.DNSNames, []string{domain}) {
		return fmt.Errorf("negotiated %q for %v", proto, cert.DNSNames)
	}
	for _, e := range cert.Extensions {
		var value []byte
		if e.Id.Equal(idACMEIdentifier) && e.Critical {
			if _, err := asn1.Unmarshal(e.Value, &value); err == nil && bytes.Equal(value, digest) {
				return nil
			}
		}
	}
	return errors.New("missing or wrong acmeIdentifier")
}
func (s *UTSACME) alpnChallenge(id string, az *fakeACMEAuthz) fakeACMEChallenge {
	return fakeACMEChallenge{URL: s.ca.baseURL + "/alpn-challenge/" + id, Type: "tls-alpn-01",
		Token: az.challenge.Token, Status: az.status}
}

// renewResponse logs CA events, numbers issued certificates and offers tls-alpn-01.
func (s *UTSACME) renewResponse(w *httptest.ResponseRecorder, r *http.Request, data []byte) error {
	path := r.URL.Path
	switch {
	case r.Method != "POST":
	case path == "/new-order" && w.Code == http.StatusCreated:
		var req struct{ Replaces string }
		_ = jwsPayload(data, &req)
		s.renew.log("new-order replaces=" + s.renew.name(req.Replaces))
	case strings.HasPrefix(path, "/challenge/"):
		s.renew.log(map[bool]string{true: "accept dns-01 ok", false: "accept dns-01 failed"}[w.Code == http.StatusOK])
	case strings.HasPrefix(path, "/authz/") && w.Code == http.StatusOK:
		id := strings.TrimPrefix(path, "/authz/")
		s.ca.mu.Lock()
		az := s.ca.authzs[id]
		s.ca.mu.Unlock()
		if az == nil || strings.HasPrefix(az.identifier.Value, "*.") {
			return nil
		}
		var body struct {
			Status     string            `json:"status"`
			Identifier json.RawMessage   `json:"identifier"`
			Challenges []json.RawMessage `json:"challenges"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			return err
		}
		alpn, _ := json.Marshal(s.alpnChallenge(id, az))
		body.Challenges = append(body.Challenges, alpn)
		w.Body.Reset()
		return json.NewEncoder(w.Body).Encode(body)
	case strings.HasSuffix(path, "/finalize"):
		return s.reissueLocked()
	}
	return nil
}
