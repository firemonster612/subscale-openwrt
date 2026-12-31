// Package oracle compares ACME renewal pieces with the pinned client: the ARI CertID and
// suggested window (tempfork/acme FetchRenewalInfo) and the tls-alpn-01 challenge certificate.
package oracle

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"net/http"
	"reflect"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	xacme "tailscale.com/tempfork/acme"
)

const (
	fieldCert   fieldName = "cert"
	fieldStatus fieldName = "status"
)

func init() {
	registerOp(oracleOp{
		name:        "acme_ari",
		requestKeys: []fieldName{fieldCert, fieldHex, fieldStatus},
		generate:    generateARI,
		reference:   referenceARI,
	})
	registerOp(oracleOp{
		name:        "tls_alpn_cert",
		requestKeys: []fieldName{fieldDomain, fieldKey, fieldToken},
		generate:    generateALPN,
		reference:   func(fields) fields { return fields{values: fieldValues{fieldHex: "verified"}} },
		accept:      verifyALPN,
	})
}

var ariKey, _ = ecdsa.GenerateKey(elliptic.P256(), crand.Reader)

func ariTime(r *rand.Rand) string {
	t := time.Unix(1600000000+r.Int63n(400000000), 0).UTC()
	if oneIn(r, 2) {
		t = t.Add(time.Duration(r.Intn(1e9)))
	}
	zone := time.UTC
	if oneIn(r, 2) {
		zone = time.FixedZone("", (r.Intn(28)-14)*1800)
	}
	return t.In(zone).Format(time.RFC3339Nano)
}

// generateARI makes a self-signed leaf with a random AKI and serial, and a renewalInfo body:
// mostly a valid window, sometimes a malformed time, an HTTP error or non-JSON.
func generateARI(r *rand.Rand) fields {
	akiLen, serialLen := r.Intn(33), 1+r.Intn(20)
	aki, serial := randBytes(r, akiLen), randBytes(r, serialLen)
	serial[0] |= 1
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(serial), AuthorityKeyId: aki,
		Subject: pkix.Name{CommonName: "node.ts.net"}, NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1800000000, 0)}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &ariKey.PublicKey, ariKey)
	if err != nil {
		panic(err)
	}
	start, end := ariTime(r), ariTime(r)
	if start > end {
		start, end = end, start
	}
	status := "200"
	body := fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q},"explanationURL":"http://ca/why"}`, start, end)
	switch r.Intn(8) {
	case 0:
		body = strings.Replace(body, "T", "_", 1)
	case 1:
		status = "404"
	case 2:
		body = "not json"
	}
	return fields{values: fieldValues{fieldCert: hex.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		fieldStatus: hex.EncodeToString([]byte(status)), fieldHex: hex.EncodeToString([]byte(body))}}
}

// referenceARI prints the renewalInfo URL FetchRenewalInfo requests, then the window's Unix
// seconds or "none" where the reference falls back to the expiry rule.
func referenceARI(f fields) fields {
	block, _ := pem.Decode(unhex(f.get(fieldCert)))
	status := string(unhex(f.get(fieldStatus)))
	var url string
	client := xacme.Client{DirectoryURL: "http://ca/directory", HTTPClient: &http.Client{Transport: acmeTransport(func(r *http.Request) (
		*http.Response,
		error,
	) {
		code, body := 200, `{"newNonce":"http://ca/nonce","newAccount":"http://ca/account","newOrder":"http://ca/new-order","renewalInfo":"http://ca/renewal-info"}`
		if r.URL.Path != "/directory" {
			url = r.URL.String()
			fmt.Sscan(status, &code)
			body = string(unhex(f.get(fieldHex)))
		}
		return &http.Response{StatusCode: code, Status: fmt.Sprint(code), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}}
	info, err := client.FetchRenewalInfo(context.Background(), block.Bytes)
	window := "none"
	if err == nil {
		window = fmt.Sprintf("%d %d", info.SuggestedWindow.Start.Unix(), info.SuggestedWindow.End.Unix())
	}
	return encoded([]byte(url + "\n" + window))
}

func generateALPN(r *rand.Rand) fields {
	return fields{values: fieldValues{fieldKey: acmeKey(r), fieldToken: hex.EncodeToString([]byte("token-" + randomHex(r, 20))),
		fieldDomain: hex.EncodeToString([]byte(fmt.Sprintf("node%d.ts.net", r.Intn(65536))))}}
}

// verifyALPN checks our challenge certificate against the one x/crypto/acme builds for the
// same account key and token: identical extensions, subject and validity, valid self-signature.
// A probe error stays an error.
func verifyALPN(input, _, got fields) fields {
	if got.get(fieldErr) != "" {
		return got
	}
	key, err := parseACMEKey(input)
	if err != nil {
		return fail(err.Error())
	}
	domain := string(unhex(input.get(fieldDomain)))
	want, err := (&acme.Client{Key: key}).TLSALPN01ChallengeCert(string(unhex(input.get(fieldToken))), domain)
	if err != nil {
		return fail(err.Error())
	}
	ref, err := x509.ParseCertificate(want.Certificate[0])
	if err != nil {
		return fail(err.Error())
	}
	ours, err := x509.ParseCertificate(unhex(got.get(fieldHex)))
	if err != nil {
		return fail(err.Error())
	}
	switch {
	case !reflect.DeepEqual(ours.Extensions, ref.Extensions):
		return fail(fmt.Sprintf("extensions %v, want %v", ours.Extensions, ref.Extensions))
	case ours.Subject.String() != ref.Subject.String() || !bytes.Equal(ours.RawIssuer, ours.RawSubject):
		return fail("subject or issuer " + ours.Subject.String())
	case ours.SerialNumber.Cmp(ref.SerialNumber) != 0 || ours.NotAfter.Sub(ours.NotBefore) != 24*time.Hour:
		return fail("serial or validity")
	case ours.SignatureAlgorithm != x509.ECDSAWithSHA256 || ours.CheckSignature(ours.SignatureAlgorithm, ours.RawTBSCertificate, ours.Signature) != nil:
		return fail("self-signature")
	}
	return fields{values: fieldValues{fieldHex: "verified"}}
}
