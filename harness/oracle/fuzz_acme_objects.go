// Package oracle compares ACME object decoding with the pinned Go ACME client.
package oracle

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"

	"golang.org/x/crypto/acme"
)

func init() {
	registerOp(oracleOp{
		name:        "acme_object",
		requestKeys: []fieldName{fieldHex, fieldKey, fieldKind},
		generate:    generateACMEObject,
		reference:   referenceACMEObject,
	})
}
func generateACMEObject(r *rand.Rand) fields {
	kind := byte(r.Intn(3))
	suffix := fmt.Sprint(r.Intn(65536))
	var object any
	switch kind {
	case 0:
		object = map[string]any{"newNonce": "http://ca/nonce/" + suffix, "newAccount": "http://ca/account/" + suffix,
			"newOrder": "http://ca/order/" + suffix, "meta": map[string]any{"termsOfService": "http://ca/terms"}}
	case 1:
		authz := []string{"http://ca/authz/" + suffix}
		if oneIn(r, 2) {
			authz = append(authz, "http://ca/base/"+suffix)
		}
		object = map[string]any{"status": "pending", "authorizations": authz, "finalize": "http://ca/finalize/" + suffix,
			"identifiers": []any{map[string]any{"type": "dns", "value": "node.ts.net"}}}
	case 2:
		challenges := []any{map[string]any{"type": "http-01", "url": "http://ca/http/" + suffix, "token": "http-token"}}
		if !oneIn(r, 5) {
			challenges = append(challenges, map[string]any{"type": "dns-01", "url": "http://ca/dns/" + suffix, "token": "dns-token-" + suffix})
		}
		object = map[string]any{"status": "pending", "identifier": map[string]any{"type": "dns", "value": "node.ts.net"}, "challenges": challenges}
	}
	body, _ := json.MarshalIndent(object, "", "  ")
	return fields{values: fieldValues{fieldKind: hex.EncodeToString([]byte{kind}), fieldHex: hex.EncodeToString(body), fieldKey: acmeKey(r)}}
}

type acmeTransport func(*http.Request) (*http.Response, error)

func (f acmeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func referenceACMEObject(f fields) fields {
	kind := unhex(f.get(fieldKind))[0]
	block, _ := pem.Decode(unhex(f.get(fieldKey)))
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		panic(err)
	}
	directory := `{"newNonce":"http://ca/nonce","newAccount":"http://ca/account","newOrder":"http://ca/new-order"}`
	client := acme.Client{Key: key, KID: "http://ca/account/1", DirectoryURL: "http://ca/directory"}
	client.HTTPClient = &http.Client{Transport: acmeTransport(func(r *http.Request) (*http.Response, error) {
		body := string(unhex(f.get(fieldHex)))
		if kind != 0 && r.URL.Path == "/directory" {
			body = directory
		}
		if r.Method == "HEAD" {
			body = ""
		}
		return &http.Response{
			StatusCode: 200,
			Status:     "200 OK",
			Header:     http.Header{"Replay-Nonce": {"nonce"}, "Location": {"http://ca/order"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})}
	var output string
	switch kind {
	case 0:
		d, err := client.Discover(context.Background())
		if err != nil {
			return fail("invalid")
		}
		output = d.NonceURL + "\n" + d.RegURL + "\n" + d.OrderURL
	case 1:
		o, err := client.GetOrder(context.Background(), "http://ca/order")
		if err != nil {
			return fail("invalid")
		}
		output = o.FinalizeURL + "\n" + strings.Join(o.AuthzURLs, "\n")
	case 2:
		az, err := client.GetAuthorization(context.Background(), "http://ca/authz")
		if err != nil {
			return fail("invalid")
		}
		for _, ch := range az.Challenges {
			if ch.Type != "dns-01" {
				continue
			}
			record, err := client.DNS01ChallengeRecord(ch.Token)
			if err != nil {
				return fail("invalid")
			}
			output = ch.URI + "\n_acme-challenge." + az.Identifier.Value + "\n" + record
			break
		}
		if output == "" {
			return fail("invalid")
		}
	}
	return encoded([]byte(output))
}
