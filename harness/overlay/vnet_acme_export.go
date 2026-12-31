// Package vnet exposes the pinned fake CA with ES256, nonce and DNS-01 checks; its renewal
// extensions are in vnet_acme_renewal.go.
package vnet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"
)

type UTSACME struct {
	ca      *fakeACMEServer
	mu      sync.Mutex
	key     *ecdsa.PublicKey
	jwk     []byte
	nonces  map[string]bool
	serial  int
	retried bool
	renew   *acmeRenewal
}

func NewUTSACME(base string, lookup func(string) []string) *UTSACME {
	ca := newFakeACMEServer(base)
	ca.lookupTXT = lookup
	return &UTSACME{ca: ca, nonces: map[string]bool{}}
}
func (s *UTSACME) RootPEM() []byte { return s.ca.rootPEM() }
func (s *UTSACME) Expired(certPEM []byte) ([]byte, error) {
	chain, _, err := s.resign(certPEM, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	return chain, err
}

// resign reissues the chain's leaf with new validity, returning the chain and new leaf.
func (s *UTSACME) resign(certPEM []byte, notBefore, notAfter time.Time) ([]byte, *x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("missing certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	root, err := x509.ParseCertificate(s.ca.rootDER)
	if err != nil {
		return nil, nil, err
	}
	leaf.NotBefore, leaf.NotAfter = notBefore, notAfter
	der, err := x509.CreateCertificate(crand.Reader, leaf, root, leaf.PublicKey, s.ca.rootKey)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), s.RootPEM()...), parsed, err
}

func (s *UTSACME) Issued() int {
	s.ca.mu.Lock()
	defer s.ca.mu.Unlock()
	return len(s.ca.certsPEM)
}

// keyAuthorization is RFC 8555's key authorization for token: the token and the account
// key's JWK thumbprint.
func (s *UTSACME) keyAuthorization(token string) string {
	thumb := sha256.Sum256(s.jwk)
	return token + "." + base64.RawURLEncoding.EncodeToString(thumb[:])
}
func (s *UTSACME) newNonce() string {
	s.serial++
	nonce := fmt.Sprintf("verified-nonce-%d", s.serial)
	s.nonces[nonce] = true
	return nonce
}
func (s *UTSACME) verify(r *http.Request, data []byte) error {
	var j struct{ Protected, Payload, Signature string }
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}
	protected, err := base64.RawURLEncoding.DecodeString(j.Protected)
	if err != nil {
		return err
	}
	var p struct {
		Alg, Nonce, URL, Kid string
		JWK                  struct{ Crv, Kty, X, Y string }
	}
	if err := json.Unmarshal(protected, &p); err != nil {
		return err
	}
	if p.Alg != "ES256" || p.URL != s.ca.baseURL+r.URL.RequestURI() || !s.nonces[p.Nonce] {
		return fmt.Errorf("invalid protected header: %s", protected)
	}
	delete(s.nonces, p.Nonce)
	pub := s.key
	if p.Kid == "" {
		x, err := base64.RawURLEncoding.DecodeString(p.JWK.X)
		if err != nil {
			return err
		}
		y, err := base64.RawURLEncoding.DecodeString(p.JWK.Y)
		if err != nil {
			return err
		}
		if p.JWK.Kty != "EC" || p.JWK.Crv != "P-256" || len(x) != 32 || len(y) != 32 {
			return fmt.Errorf("invalid JWK")
		}
		point := append(append([]byte{4}, x...), y...)
		pub, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return err
		}
	} else if p.Kid != s.ca.baseURL+"/account/1" || pub == nil {
		return fmt.Errorf("unknown account")
	}
	sig, err := base64.RawURLEncoding.DecodeString(j.Signature)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(j.Protected + "." + j.Payload))
	if len(sig) != 64 || !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return fmt.Errorf("invalid ES256 signature")
	}
	if p.Kid == "" {
		s.key = pub
		s.jwk = []byte(fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, p.JWK.X, p.JWK.Y))
	}
	if strings.HasPrefix(r.URL.Path, "/challenge/") {
		s.ca.mu.Lock()
		defer s.ca.mu.Unlock()
		for _, az := range s.ca.authzs {
			if az.challenge.URL != p.URL {
				continue
			}
			digest := sha256.Sum256([]byte(s.keyAuthorization(az.challenge.Token)))
			value := base64.RawURLEncoding.EncodeToString(digest[:])
			if !slices.Contains(s.ca.lookupTXT("_acme-challenge."+strings.TrimPrefix(az.identifier.Value, "*.")), value) {
				return fmt.Errorf("wrong DNS-01 TXT value")
			}
		}
	}
	return nil
}
func (s *UTSACME) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var data []byte
	if r.Method == "POST" {
		var err error
		data, err = io.ReadAll(io.LimitReader(r.Body, 8193))
		if err != nil || len(data) > 8192 {
			http.Error(w, "request too large", 400)
			return
		}
		if err := s.verify(r, data); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		if !s.retried {
			s.retried = true
			w.Header().Set("Replay-Nonce", s.newNonce())
			writeACMEProblemType(w, 400, "badNonce", "exercise nonce retry")
			return
		}
	}
	response := httptest.NewRecorder()
	if s.renew == nil || !s.renewRequest(response, r, data) {
		s.ca.ServeHTTP(response, r)
		if s.renew != nil {
			if err := s.renewResponse(response, r, data); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}
	for key, values := range response.Header() {
		w.Header()[key] = values
	}
	w.Header().Set("Replay-Nonce", s.newNonce())
	w.WriteHeader(response.Code)
	_, _ = w.Write(response.Body.Bytes())
}
