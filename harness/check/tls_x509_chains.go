// Generated chains checked against Go's chain verifier and the C probe: key strength,
// critical extensions, key usage, name constraints, chain length and trust anchors.

package check

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
)

// x509ChainCase is one generated chain, the verdict both verifiers must reach and why.
type x509ChainCase struct {
	spec tlsChainSpec
	// anchorIntermediate trusts the first intermediate instead of the root.
	anchorIntermediate bool
	// includeRoot has the server send the root after the chain.
	includeRoot bool
	want        x509Verdict
	reason      string
}

var (
	oidSubjectKeyID   = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37}
	// DER of an empty SEQUENCE: an extended key usage extension listing nothing.
	emptyExtKeyUsage = []byte{0x30, 0}
)

func x509ChainCases() []x509ChainCase {
	cases := []x509ChainCase{
		{spec: tlsChainSpec{name: "rsa1024-leaf", key: keyAt(0, keyRSA1024)}, want: x509Verdict{goAccepts: true},
			reason: "deliberate parity difference: ours keeps OpenSSL's default security level, which refuses 1024-bit RSA"},
		{spec: tlsChainSpec{name: "rsa1024-intermediate", key: keyAt(1, keyRSA1024)}, want: x509Verdict{goAccepts: true},
			reason: "deliberate parity difference: ours keeps OpenSSL's default security level, which refuses 1024-bit RSA"},
		{spec: tlsChainSpec{name: "alternate-eku", alternateEKU: true}, want: accepts(true),
			reason: "the server-auth intermediate is chosen over its client-auth-only copy"},
		{spec: tlsChainSpec{name: "leaf-key-encipherment", change: certAt(0, keyUsage(x509.KeyUsageKeyEncipherment))}, want: accepts(true),
			reason: "Go does not check the leaf's key usage"},
		{spec: tlsChainSpec{name: "common-name-only", change: certAt(0, commonNameOnly)}, want: accepts(false),
			reason: "Go ignores the Common Name: the host must be a subject alternative name"},
		{spec: tlsChainSpec{name: "excluded-dns", change: certAt(1, excludeDNS("localhost"))}, want: accepts(false),
			reason: "the intermediate's name constraints exclude localhost"},
		{spec: tlsChainSpec{name: "permitted-dns", change: certAt(1, permitDNS("localhost", "example.test"))}, want: accepts(true),
			reason: "the intermediate's name constraints permit localhost"},
		{spec: tlsChainSpec{name: "intermediate-anchor"}, anchorIntermediate: true, want: accepts(true),
			reason: "a trusted intermediate is an anchor; the root need not be trusted"},
	}
	for at, position := range []string{"leaf", "intermediate", "root"} {
		cases = append(cases,
			x509ChainCase{spec: tlsChainSpec{name: "empty-eku-" + position, change: certAt(at, extension(oidExtKeyUsage, false, emptyExtKeyUsage))},
				want: accepts(true), reason: "Go treats an empty extended key usage list as no restriction"},
			x509ChainCase{spec: tlsChainSpec{name: "client-auth-" + position, change: certAt(at, clientAuthOnly)},
				want: accepts(false), reason: "every certificate that lists extended key usages must allow server auth"})
	}
	for at := range 3 {
		for _, id := range []asn1.ObjectIdentifier{oidSubjectKeyID, oidAuthorityKeyID} {
			value := []byte{4, 1, 1} // OCTET STRING 01
			if id.Equal(oidAuthorityKeyID) {
				value = []byte{0x30, 3, 0x80, 1, 1} // SEQUENCE { [0] 01 }
			}
			cases = append(cases, x509ChainCase{spec: tlsChainSpec{name: fmt.Sprintf("critical-key-id-%d-at-%d", id[3], at),
				change: certAt(at, extension(id, true, value))}, want: accepts(false),
				reason: "RFC 5280 4.2.1.1 and 4.2.1.2: key identifiers must not be critical"})
		}
	}
	for _, count := range []int{5, x509MaxChain} {
		for _, includeRoot := range []bool{false, true} {
			cases = append(cases, x509ChainCase{spec: tlsChainSpec{name: fmt.Sprintf("chain-%d", count), count: count},
				includeRoot: includeRoot, want: accepts(true), reason: "a chain within X509_MAX_CHAIN certificates"})
		}
	}
	return cases
}

// x509MaxChain is X509_MAX_CHAIN in src/crypto/x509.h: the longest chain ours verifies;
// TestConstantsMatchC ties it to the C source.
const x509MaxChain = 6

func tlsX509Chains(ctx context.Context, dir string) error {
	if err := tlsX509SameSubjectRoots(ctx, dir); err != nil {
		return err
	}
	for _, c := range x509ChainCases() {
		fixture, bundle, err := c.generate()
		if err != nil {
			return err
		}
		if err := tlsX509Case(ctx, dir, fixture, bundle, c.want); err != nil {
			return fmt.Errorf("%w (%s)", err, c.reason)
		}
	}
	return nil
}

func tlsX509SameSubjectRoots(ctx context.Context, dir string) error {
	spec := tlsChainSpec{name: "same-subject-roots", count: 2}
	var fixtures [2]tlsFixture
	var bundle []byte
	for i := range fixtures {
		fixture, err := tlsGeneratedFixture(spec)
		if err != nil {
			return err
		}
		fixture.Name = fmt.Sprintf("%s-%d", spec.name, i+1)
		fixtures[i] = fixture
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER[1]})...)
	}
	// Both roots have the same subject and serial but different keys. Neither
	// leaf has an authority key ID because its parent template lacks a subject key ID.
	for _, fixture := range fixtures {
		if err := tlsX509Case(ctx, dir, fixture, bundle, accepts(true)); err != nil {
			return err
		}
	}
	return nil
}

// generate returns the case's chain and the PEM root bundle that trusts its anchor.
func (c x509ChainCase) generate() (tlsFixture, []byte, error) {
	if c.spec.count == 0 {
		c.spec.count = 3
	}
	fixture, err := tlsGeneratedFixture(c.spec)
	if err != nil {
		return tlsFixture{}, nil, err
	}
	anchor := fixture.DER[len(fixture.DER)-1]
	if c.anchorIntermediate {
		anchor = fixture.DER[1]
	}
	if c.includeRoot {
		fixture.Name += "-root-included"
		fixture.DER = append(fixture.DER, anchor)
	}
	return fixture, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchor}), nil
}

// certAt applies edit to the certificate at position at, the leaf being 0.
func certAt(at int, edit func(*x509.Certificate)) func(int, *x509.Certificate) {
	return func(i int, cert *x509.Certificate) {
		if i == at {
			edit(cert)
		}
	}
}

func keyUsage(usage x509.KeyUsage) func(*x509.Certificate) {
	return func(cert *x509.Certificate) { cert.KeyUsage = usage }
}

func extension(id asn1.ObjectIdentifier, critical bool, value []byte) func(*x509.Certificate) {
	return func(cert *x509.Certificate) {
		cert.ExtraExtensions = []pkix.Extension{{Id: id, Critical: critical, Value: value}}
	}
}

func commonNameOnly(cert *x509.Certificate) {
	cert.Subject.CommonName = "localhost"
	cert.DNSNames = nil
}

func clientAuthOnly(cert *x509.Certificate) {
	cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
}

func excludeDNS(domains ...string) func(*x509.Certificate) {
	return func(cert *x509.Certificate) { cert.ExcludedDNSDomains = domains }
}

func permitDNS(domains ...string) func(*x509.Certificate) {
	return func(cert *x509.Certificate) { cert.PermittedDNSDomains = domains }
}
