// Package oracle verifies ACME signatures, thumbprints and CSRs against Go crypto and x/acme.
package oracle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"reflect"
	"strings"

	"golang.org/x/crypto/acme"
)

const (
	fieldKid     fieldName = "kid"
	fieldPayload fieldName = "payload"
)

func init() {
	registerOp(oracleOp{
		name:        "acme_jws",
		requestKeys: []fieldName{fieldKey, fieldKid, fieldNonce, fieldPayload, fieldToken, fieldURL},
		generate:    generateACME,
		reference:   func(fields) fields { return fields{values: fieldValues{fieldHex: "verified"}} },
		accept:      verifyJWS,
	})
	registerOp(oracleOp{
		name:        "csr",
		requestKeys: []fieldName{fieldDomain, fieldKey},
		generate:    generateCSR,
		reference:   func(fields) fields { return fields{values: fieldValues{fieldHex: "verified"}} },
		accept:      verifyCSR,
	})
}
func acmeKey(r *rand.Rand) string {
	data := randBytes(r, 32)
	curve := elliptic.P256()
	n := new(big.Int).Sub(curve.Params().N, big.NewInt(1))
	d := new(big.Int).SetBytes(data)
	d.Mod(d, n)
	d.Add(d, big.NewInt(1))
	key, err := ecdsa.ParseRawPrivateKey(curve, d.FillBytes(make([]byte, 32)))
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}
func generateACME(r *rand.Rand) fields {
	kid := ""
	if oneIn(r, 2) {
		kid = "https://ca.test/account/" + fmt.Sprint(r.Intn(1000))
	}
	payload := []string{
		"",
		`{}`,
		`{"onlyReturnExisting":true}`,
		`{"termsOfServiceAgreed":true}`,
		`{"identifiers":[{"type":"dns","value":"node.ts.net"}]}`,
	}[r.Intn(5)]
	return fields{values: fieldValues{fieldKey: acmeKey(r), fieldToken: hex.EncodeToString([]byte("token-" + randomHex(r, 20))),
		fieldNonce: hex.EncodeToString([]byte("nonce-" + randomHex(
			r,
			20,
		))), fieldURL: hex.EncodeToString([]byte("https://ca.test/order/" + fmt.Sprint(r.Intn(1000)))),
		fieldKid: hex.EncodeToString([]byte(kid)), fieldPayload: hex.EncodeToString([]byte(payload))}}
}
func generateCSR(r *rand.Rand) fields {
	domain := fmt.Sprintf("node%d.ts.net", r.Intn(65536))
	if oneIn(r, 3) {
		domain = strings.Repeat("a", 63) + ".ts.net"
	}
	if oneIn(r, 2) {
		domain = "*." + domain
	}
	return fields{values: fieldValues{fieldKey: acmeKey(r), fieldDomain: hex.EncodeToString([]byte(domain))}}
}

// parseACMEKey reads the request's PEM-encoded P-256 account key.
func parseACMEKey(input fields) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(unhex(input.get(fieldKey)))
	if block == nil {
		return nil, errors.New("key PEM")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

// verifyCSR checks our CSR's key, names and signature; a probe error stays an error.
func verifyCSR(input, _, got fields) fields {
	if got.get(fieldErr) != "" {
		return got
	}
	key, err := parseACMEKey(input)
	if err != nil {
		return fail(err.Error())
	}
	csr, err := x509.ParseCertificateRequest(unhex(got.get(fieldHex)))
	if err != nil {
		return fail(err.Error())
	}
	domain := string(unhex(input.get(fieldDomain)))
	names := []string{domain}
	if len(domain) > 2 && domain[:2] == "*." {
		names = append(names, domain[2:])
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) || csr.CheckSignature() != nil || csr.Subject.CommonName != domain ||
		!reflect.DeepEqual(csr.DNSNames, names) || csr.SignatureAlgorithm != x509.ECDSAWithSHA256 || len(csr.Extensions) != 1 {
		return fail("CSR contents or signature")
	}
	return fields{values: fieldValues{fieldHex: "verified"}}
}

// verifyJWS checks our JWS, JWK and DNS-01 record against x/crypto/acme; a probe error
// stays an error.
func verifyJWS(input, _, got fields) fields {
	if got.get(fieldErr) != "" {
		return got
	}
	key, err := parseACMEKey(input)
	if err != nil {
		return fail(err.Error())
	}
	var output struct {
		JWS    struct{ Protected, Payload, Signature string }
		JWK    json.RawMessage
		Record string
	}
	if err := json.Unmarshal(unhex(got.get(fieldHex)), &output); err != nil {
		return fail(err.Error())
	}
	raw := base64.RawURLEncoding
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		return fail(err.Error())
	}
	expectedJWK := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, raw.EncodeToString(pub[1:33]), raw.EncodeToString(pub[33:]))
	if !bytes.Equal(output.JWK, []byte(expectedJWK)) {
		return fail("JWK encoding")
	}
	protected, err := raw.DecodeString(output.JWS.Protected)
	if err != nil {
		return fail(err.Error())
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(protected, &header); err != nil {
		return fail(err.Error())
	}
	expected := map[string]any{"alg": "ES256", "nonce": string(unhex(input.get(fieldNonce))), "url": string(unhex(input.get(fieldURL)))}
	kid := string(unhex(input.get(fieldKid)))
	if kid != "" {
		expected["kid"] = kid
	} else {
		expected["jwk"] = json.RawMessage(expectedJWK)
	}
	h, _ := json.Marshal(expected)
	var want map[string]json.RawMessage
	_ = json.Unmarshal(h, &want)
	if !reflect.DeepEqual(header, want) {
		return fail("protected header")
	}
	payload, err := raw.DecodeString(output.JWS.Payload)
	if err != nil || !bytes.Equal(payload, unhex(input.get(fieldPayload))) {
		return fail("payload encoding")
	}
	signature, err := raw.DecodeString(output.JWS.Signature)
	if err != nil || len(signature) != 64 {
		return fail("signature encoding")
	}
	digest := sha256.Sum256([]byte(output.JWS.Protected + "." + output.JWS.Payload))
	if !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return fail("ES256 signature")
	}
	client := acme.Client{Key: key}
	record, err := client.DNS01ChallengeRecord(string(unhex(input.get(fieldToken))))
	if err != nil || record != output.Record {
		return fail("DNS-01 thumbprint")
	}
	return fields{values: fieldValues{fieldHex: "verified"}}
}
