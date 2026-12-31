// Verify the bounded C TLS client against Go's TLS implementation and chains.

package check

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	registerModes("tlscheck", modes{"": tlsFullCheck, "x509": tlsX509Check, "doh": tlsDoHOnly})
}

func tlsDoHOnly(ctx context.Context) error {
	fixtures, err := loadTLSFixtures()
	if err != nil {
		return err
	}
	return tlsDoHCheck(ctx, fixtures[0])
}

func tlsFullCheck(ctx context.Context) error {
	fixtures, err := loadTLSFixtures()
	if err != nil {
		return err
	}
	var chain tlsFixture
	if err := json.Unmarshal(tlsP384ChainJSON, &chain); err != nil {
		return err
	}
	fixtures = append(fixtures, chain)
	for _, spec := range []tlsChainSpec{{name: "ed25519", count: 3}, {name: "p384", count: 3, key: func(int) tlsKeyKind { return keyP384 }}} {
		fixture, err := tlsGeneratedFixture(spec)
		if err != nil {
			return err
		}
		fixtures = append(fixtures, fixture)
	}
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "tlscheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "roots.pem")
	for i, fixture := range fixtures {
		leaf, err := x509.ParseCertificate(fixture.DER[0])
		if err != nil {
			return err
		}
		for _, mode := range tlsModes {
			if !mode.fits(leaf) {
				continue
			}
			roots := fixture.DER[2]
			if mode.otherRoots {
				roots = fixtures[(i+1)%len(fixtures)].DER[2]
			}
			if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: roots}), 0600); err != nil {
				return err
			}
			if err := tlsModeCase(ctx, fixture, leaf, root, mode); err != nil {
				return err
			}
		}
	}
	if err := tlsDoHCheck(ctx, fixtures[0]); err != nil {
		return err
	}
	return tlsX509Check(ctx)
}

// tlsModeCase runs the C probe against fixture served as mode says, trusting root.
func tlsModeCase(ctx context.Context, fixture tlsFixture, leaf *x509.Certificate, root string, mode tlsMode) error {
	port, done, closeServer, err := tlsServer(ctx, fixture, mode.server)
	if err != nil {
		return err
	}
	command := []string{port, root, mode.host, mode.argv()}
	switch mode.pin {
	case pinLeaf, pinWrongLeaf:
		digest := sha256.Sum256(fixture.DER[0])
		if mode.pin == pinWrongLeaf {
			digest[0] ^= 1
		}
		command = append(command, hex.EncodeToString(digest[:]))
	}
	output, clientErr := exec.CommandContext(ctx, sys.NativeBinary("tlscheck"), command...).CombinedOutput()
	closeServer()
	serverErr := <-done
	exit := tlsExitCode(clientErr)
	if fault := mode.server.fault; fault != noFault {
		code := fault.probeError()
		if exit != tlsExitRecordError || !strings.Contains(string(output), fmt.Sprintf("TLS error=%d state=3", code)) {
			return fmt.Errorf("%s/%s must return TLS error %d: %v\n%s", fixture.Name, mode.name, code, clientErr, output)
		}
	} else if mode.rejects {
		if exit != tlsExitRejected {
			return fmt.Errorf("%s/%s must reject during handshake: %v\n%s", fixture.Name, mode.name, clientErr, output)
		}
	} else if clientErr != nil || serverErr != nil {
		return fmt.Errorf("%s/%s client=%v server=%v\n%s", fixture.Name, mode.name, clientErr, serverErr, output)
	}
	fmt.Printf("tlscheck %s/%s PASS\n%s", fixture.Name, mode.name, output)
	return nil
}

func tlsDoHCheck(ctx context.Context, fixture tlsFixture) error {
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "doh-tlscheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER[2]}), 0600); err != nil {
		return err
	}
	for _, mode := range tlsDoHModes {
		port, done, closeServer, err := tlsServer(ctx, fixture, mode.server)
		if err != nil {
			return err
		}
		out, clientErr := exec.CommandContext(ctx, sys.NativeBinary("tlscheck"), port, root, mode.host, mode.argv()).CombinedOutput()
		closeServer()
		serverErr := <-done
		if mode.rejects {
			if tlsExitCode(clientErr) != tlsExitRejected || serverErr == nil || !strings.Contains(serverErr.Error(), "unsupported versions") {
				return fmt.Errorf("DoH accepted TLS 1.2 or failed for another reason: client=%v server=%v\n%s", clientErr, serverErr, out)
			}
		} else if clientErr != nil || serverErr != nil {
			return fmt.Errorf("DoH over TLS 1.3: client=%v server=%v\n%s", clientErr, serverErr, out)
		}
		fmt.Printf("tlscheck %s PASS\n", mode.name)
	}
	return nil
}

// Compare the public certificate-verification outcome with the pinned Go x509.
func tlsX509Check(ctx context.Context) error {
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "tls-x509-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := tlsX509Names(ctx, dir); err != nil {
		return err
	}
	if err := tlsX509Chains(ctx, dir); err != nil {
		return err
	}
	return tlsX509PEMBundles(ctx, dir)
}

func tlsX509PEMBundles(ctx context.Context, dir string) error {
	fixture, err := tlsGeneratedFixture(tlsChainSpec{name: "pem", count: 3})
	if err != nil {
		return err
	}
	// Force required padding without changing the certificate's DER validity.
	for len(fixture.DER[2])%3 == 0 {
		fixture, err = tlsGeneratedFixture(tlsChainSpec{name: fixture.Name + "x", count: 3})
		if err != nil {
			return err
		}
	}
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER[2]})
	lines := strings.Split(strings.TrimSpace(string(bundle)), "\n")
	body := strings.Join(lines[1:len(lines)-1], "")
	wrap := func(body string) []byte { return []byte(lines[0] + "\n" + body + "\n" + lines[len(lines)-1] + "\n") }
	for _, tc := range []struct {
		name   string
		bundle []byte
		want   bool
	}{
		{"one-line", wrap(body), true},
		{"body-whitespace", wrap(strings.Join(strings.Split(body, ""), " \t\r\n")), true},
		{"long-whitespace-line", wrap(strings.Repeat(" \t", 10000) + body), true},
		{"no-final-newline", bytes.TrimSuffix(bundle, []byte("\n")), true},
		{"crlf", bytes.ReplaceAll(bundle, []byte("\n"), []byte("\r\n")), true},
		{
			"marker-whitespace",
			[]byte(lines[0] + strings.Repeat(" \t", 100) + "\r\n" + body + "\n" + lines[len(lines)-1] + strings.Repeat(" \t", 100) + "\r\n"),
			true,
		},
		{"bad-padding", wrap(body[:1] + "=" + body[1:]), false},
		{"end-internal-cr", bytes.ReplaceAll(bundle, []byte("END CERTIFICATE"), []byte("END CER\rTIFICATE")), false},
		{"missing-padding", wrap(strings.TrimRight(body, "=")), false},
		{"extra-padding", wrap(body + "="), false},
		{"wrong-type", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: fixture.DER[2]}), false},
		{"headers", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Comment": "ignored"}, Bytes: fixture.DER[2]}), false},
		{"garbage-between-blocks", append([]byte("garbage\n-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\nmore garbage\n"), bundle...), true},
		{"wrong-type-then-good", append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: fixture.DER[2]}), bundle...), true},
	} {
		fixture.Name = "pem-" + tc.name
		if err := tlsX509Case(ctx, dir, fixture, tc.bundle, accepts(tc.want)); err != nil {
			return err
		}
	}
	for _, width := range []int{1, 94, 95, 96, 97, 511, 512, 513} {
		var wrapped strings.Builder
		for pos := 0; pos < len(body); pos += width {
			wrapped.WriteString(body[pos:min(pos+width, len(body))])
			wrapped.WriteByte('\n')
		}
		fixture.Name = fmt.Sprintf("pem-line-width-%d", width)
		if err := tlsX509Case(ctx, dir, fixture, wrap(wrapped.String()), accepts(true)); err != nil {
			return err
		}
	}
	return nil
}

// x509Verdict is whether Go's verifier and the C probe accept a chain.
type x509Verdict struct{ goAccepts, cAccepts bool }

// accepts is the verdict when both implementations agree.
func accepts(ok bool) x509Verdict { return x509Verdict{ok, ok} }

// x509Host is the name a chain is verified for: the fixture's, or localhost.
func x509Host(fixture tlsFixture) string {
	if fixture.Hostname == "" {
		return "localhost"
	}
	return fixture.Hostname
}

// goVerify verifies fixture's chain, all but its last certificate, with the pinned Go
// x509 against the roots in bundle.
func goVerify(fixture tlsFixture, bundle []byte) error {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(bundle)
	intermediates := x509.NewCertPool()
	var leaf *x509.Certificate
	for i, der := range fixture.DER[:len(fixture.DER)-1] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if i == 0 {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates,
		DNSName: x509Host(fixture), CurrentTime: time.Unix(1800000000, 0)})
	return err
}

func tlsX509Case(ctx context.Context, dir string, fixture tlsFixture, bundle []byte, want x509Verdict) error {
	host := x509Host(fixture)
	goErr := goVerify(fixture, bundle)
	if (goErr == nil) != want.goAccepts {
		return fmt.Errorf("%s Go acceptance=%t, want %t: %v", fixture.Name, goErr == nil, want.goAccepts, goErr)
	}
	path := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(path, bundle, 0600); err != nil {
		return err
	}
	sni := "localhost"
	if fixture.Hostname != "" {
		sni = strings.TrimRight(fixture.Hostname, ".")
	}
	port, done, closeServer, err := tlsServer(ctx, fixture, tlsServerOpts{sni: sni})
	if err != nil {
		return err
	}
	system := filepath.Join(dir, "system")
	if err := os.MkdirAll(filepath.Join(system, "certs"), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(system, "certs", "ca-certificates.crt"), bundle, 0600); err != nil {
		return err
	}
	output, clientErr := exec.CommandContext(ctx, "unshare", "--mount", "--propagation", "private", "sh", "-eu", "-c",
		`mount --bind "$1" /etc/ssl; shift; exec "$@"`, "tls-system-roots", system,
		sys.NativeBinary("tlscheck"), port, "", host).CombinedOutput()
	closeServer()
	serverErr := <-done
	if want.cAccepts {
		if clientErr != nil || serverErr != nil {
			return fmt.Errorf("%s client=%v server=%v\n%s", fixture.Name, clientErr, serverErr, output)
		}
	} else if tlsExitCode(clientErr) != tlsExitRejected {
		return fmt.Errorf("%s must reject during handshake: %v\n%s", fixture.Name, clientErr, output)
	}
	fmt.Printf("tlscheck x509/%s Go accept=%t C accept=%t PASS\n%s", fixture.Name, want.goAccepts, want.cAccepts, output)
	return nil
}
