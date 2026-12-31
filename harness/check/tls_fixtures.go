// Certificate chains shared by the TLS, DERP and control checks and memory probes.

package check

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// The ECDSA, RSA and Ed25519 chains were generated with crypto/x509.

//go:embed testdata/tls-chains.json
var tlsFixturesJSON []byte

// loadTLSFixtures decodes the embedded chains; the ECDSA one comes first.
func loadTLSFixtures() ([]tlsFixture, error) {
	var fixtures []tlsFixture
	err := json.Unmarshal(tlsFixturesJSON, &fixtures)
	return fixtures, err
}

// P-256 leaf signed by a P-384 intermediate.

//go:embed testdata/tls-p384-chain.json
var tlsP384ChainJSON []byte

type tlsFixture struct {
	Name     string
	DER      [][]byte
	Key      []byte
	Hostname string
}

// tlsKeyKind is a generated certificate's key algorithm.
type tlsKeyKind int

const (
	keyEd25519 tlsKeyKind = iota
	keyP384
	keyRSA1024
)

// keyAt gives certificate at kind's key and the others Ed25519 keys.
func keyAt(at int, kind tlsKeyKind) func(int) tlsKeyKind {
	return func(i int) tlsKeyKind {
		if i == at {
			return kind
		}
		return keyEd25519
	}
}

func (k tlsKeyKind) generate() (crypto.Signer, error) {
	switch k {
	case keyRSA1024:
		return rsa.GenerateKey(rand.Reader, 1024)
	case keyP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return key, err
}

// tlsChainSpec describes a generated chain: a leaf, then count-1 CAs, the
// last self-signed.
type tlsChainSpec struct {
	name   string               // labels the certificates' subjects and nothing else
	count  int                  // certificates, the root included
	key    func(int) tlsKeyKind // each certificate's key; Ed25519 throughout when nil
	change func(int, *x509.Certificate)
	// alternateEKU also issues a client-auth-only copy of the first
	// intermediate, sent just before it.
	alternateEKU bool
}

func tlsGeneratedFixture(spec tlsChainSpec) (tlsFixture, error) {
	count := spec.count
	templates := make([]*x509.Certificate, count)
	keys := make([]crypto.Signer, count)
	f := tlsFixture{Name: spec.name}
	for i := range templates {
		kind := keyEd25519
		if spec.key != nil {
			kind = spec.key(i)
		}
		key, err := kind.generate()
		if err != nil {
			return f, err
		}
		keys[i] = key
		templates[i] = &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: fmt.Sprintf("%s%d", spec.name, i)},
			NotBefore: time.Unix(1767225600, 0), NotAfter: time.Unix(2082758400, 0), BasicConstraintsValid: true, IsCA: i > 0,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames: []string{"localhost", "*.example.test"}}
		if i > 0 {
			templates[i].KeyUsage |= x509.KeyUsageCertSign
		}
		if spec.change != nil {
			spec.change(i, templates[i])
		}
	}
	for i := range templates {
		parent := min(i+1, count-1)
		der, err := x509.CreateCertificate(rand.Reader, templates[i], templates[parent], keys[i].Public(), keys[parent])
		if err != nil {
			return f, err
		}
		if spec.alternateEKU && i == 1 {
			bad := *templates[i]
			bad.SerialNumber = big.NewInt(int64(count + 1))
			bad.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			alternate, err := x509.CreateCertificate(rand.Reader, &bad, templates[parent], keys[i].Public(), keys[parent])
			if err != nil {
				return f, err
			}
			f.DER = append(f.DER, alternate)
		}
		f.DER = append(f.DER, der)
	}
	key, err := x509.MarshalPKCS8PrivateKey(keys[0])
	if err != nil {
		return f, err
	}
	f.Key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	return f, nil
}

func tlsMetaCert() ([]byte, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "derpkey" + strings.Repeat("0", 64)},
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1710000000, 0), BasicConstraintsValid: true}
	return x509.CreateCertificate(rand.Reader, t, t, pub, key)
}
