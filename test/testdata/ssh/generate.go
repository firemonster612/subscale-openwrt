// Generate host-key fixtures using the pinned Go SSH implementation. Run it from harness/;
// README beside it has the command.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"golang.org/x/crypto/ssh"
	"os"
	"strings"
)

func main() {
	rsaKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		panic(e)
	}
	ec, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		panic(e)
	}
	_, ed, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		panic(e)
	}
	for i, k := range []any{rsaKey, ec, ed} {
		typ := []string{"rsa", "ecdsa", "ed25519"}[i]
		der, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			panic(e)
		}
		os.WriteFile("../test/testdata/ssh/"+typ+".pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)
		s, e := ssh.NewSignerFromKey(k)
		if e != nil {
			panic(e)
		}
		os.WriteFile("../test/testdata/ssh/"+typ+".pub", []byte(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))), 0600)
		p, e := ssh.MarshalPrivateKey(k, "")
		if e != nil {
			panic(e)
		}
		os.WriteFile("../test/testdata/ssh/"+typ+".openssh", pem.EncodeToMemory(p), 0600)
	}
}
