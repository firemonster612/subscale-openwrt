// Wildcard regressions checked against Go's VerifyHostname and chain verifier.

package check

import (
	"context"
	"crypto/x509"
	"encoding/pem"
)

func tlsX509Names(ctx context.Context, dir string) error {
	for _, tc := range []struct {
		name, san, host string
		want            bool
	}{
		{"empty-label", "*.test", ".test", false},
		{"invalid-trailing-dot", "-derp.test", "-derp.test.", false},
		{"pattern-trailing-dot", "*.test.", "derp.test.", false},
		{"double-dot", "*.test", "derp.test..", false},
		{"wildcard-trailing-dot", "*.test", "derp.test.", true},
		{"invalid-exact", "-derp.test", "-DERP.test", true},
		{"trailing-dot-exact", "derp.test.", "DERP.test.", true},
		{"empty-label-exact", "derp..test", "DERP..test", true},
		{"dot", ".", ".", false},
		{"underscore", "*.test", "_derp.test", true},
		{"wildcard-single-suffix", "*.test", "derp.test", true},
		{"wildcard-case", "*.TEST", "DERP.test", true},
		{"wildcard-nested", "*.test", "sub.derp.test", false},
		{"wildcard-empty", "*.test", "test", false},
		{"wildcard-partial", "der*.test", "derp.test", false},
		{"wildcard-right", "derp.*", "derp.test", false},
		{"wildcard-bare", "*", "derp", false},
		{"wildcard-invalid-label", "*.test", "-derp.test", false},
	} {
		fixture, err := tlsGeneratedFixture(tlsChainSpec{name: tc.name, count: 3, change: func(i int, cert *x509.Certificate) {
			if i == 0 {
				cert.DNSNames = []string{tc.san}
			}
		}})
		if err != nil {
			return err
		}
		fixture.Hostname = tc.host
		if err := tlsX509Case(ctx, dir, fixture, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER[2]}), accepts(tc.want)); err != nil {
			return err
		}
	}
	return nil
}
