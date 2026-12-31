// The TLS check's cases: what the C probe is asked to do, how the Go server
// behaves, and the verdict the probe must reach.

package check

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os/exec"
)

// tlsMode is one TLS check case.
type tlsMode struct {
	name       string // also test/proto/tlscheck.c's mode argument, unless probeMode is set
	probeMode  string
	host       string // the host the probe connects to and verifies
	otherRoots bool   // trust the next fixture's root instead of this one's
	ipSAN      bool   // needs a certificate naming 127.0.0.1 and ::1
	rsaLeaf    bool   // needs an RSA leaf key
	pin        tlsPin
	rejects    bool // the probe must refuse the server during the handshake
	server     tlsServerOpts
}

// tlsPin is the pin passed to the probe after its mode.
type tlsPin int

const (
	noPin        tlsPin = iota
	pinLeaf             // SHA-256 of the leaf certificate
	pinWrongLeaf        // that digest with one bit flipped
)

// tlsChain is the certificate chain the Go server sends.
type tlsChain int

const (
	chainFull     tlsChain = iota // leaf and intermediates, without the root
	chainLeaf                     // the leaf alone
	chainMeta                     // leaf, first intermediate, then a DERP meta certificate
	chainLeafMeta                 // leaf, then a DERP meta certificate
)

// tlsFault is the record the Go server corrupts after its handshake.
type tlsFault int

const (
	noFault tlsFault = iota
	faultBadMAC
	faultOversizedRecord
)

// probeError is the TLS error test/proto/tlscheck.c reports for the fault.
func (f tlsFault) probeError() int {
	return map[tlsFault]int{faultBadMAC: -22, faultOversizedRecord: -23}[f]
}

// test/proto/tlscheck.c's exit statuses.
const (
	tlsExitRejected    = 5 // refused the server during the handshake
	tlsExitRecordError = 8 // a TLS record failed after the handshake
)

// tlsExitCode is the probe's exit status, 0 when it succeeded and -1 when it did not run.
func tlsExitCode(err error) int {
	var exit *exec.ExitError
	if err == nil {
		return 0
	}
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return -1
}

// tlsServerOpts configures the Go TLS server for one connection.
type tlsServerOpts struct {
	sni       string      // the server name the client must send
	curve     tls.CurveID // key exchange group; X25519 when zero
	tls12     bool        // TLS 1.2 only, instead of TLS 1.3 only
	chain     tlsChain
	pss384    bool // sign only with RSA-PSS SHA-384
	keyUpdate bool // inject a KeyUpdate before the first application record
	fragment  bool // split encrypted handshake records into 97-byte pieces
	fault     tlsFault
	aes128    bool // the client must negotiate TLS_AES_128_GCM_SHA256
	doh       bool // answer one DNS-over-HTTPS query instead of echoing
}

var tlsLocalhost = tlsServerOpts{sni: "localhost"}

// tlsModes are the cases run against every fixture that fits them.
var tlsModes = []tlsMode{
	{name: "ok", host: "localhost", server: tlsLocalhost},
	{name: "oversized-record", host: "localhost", server: tlsServerOpts{sni: "localhost", fault: faultOversizedRecord}},
	{name: "bad-mac", host: "localhost", server: tlsServerOpts{sni: "localhost", fault: faultBadMAC}},
	{name: "update", host: "localhost", server: tlsServerOpts{sni: "localhost", keyUpdate: true}},
	{name: "fragment", host: "localhost", server: tlsServerOpts{sni: "localhost", fragment: true}},
	{name: "wrong-host", host: "wrong.invalid", rejects: true, server: tlsLocalhost},
	{name: "untrusted", host: "localhost", otherRoots: true, rejects: true, server: tlsLocalhost},
	{name: "expired", host: "localhost", rejects: true, server: tlsLocalhost},
	{name: "hrr", host: "localhost", server: tlsServerOpts{sni: "localhost", curve: tls.CurveP256}},
	{name: "hybrid-p256", host: "localhost", server: tlsServerOpts{sni: "localhost", curve: tls.SecP256r1MLKEM768}},
	{name: "hybrid-p384", host: "localhost", server: tlsServerOpts{sni: "localhost", curve: tls.SecP384r1MLKEM1024}},
	{name: "aes", host: "localhost", server: tlsServerOpts{sni: "localhost", aes128: true}},
	{name: "tls12", host: "localhost", server: tlsServerOpts{sni: "localhost", tls12: true}},
	{name: "ip", host: "127.0.0.1", ipSAN: true, server: tlsServerOpts{}},
	{name: "ip6", host: "[::1%lo]", ipSAN: true, server: tlsServerOpts{}},
	{name: "ip-wrong", host: "127.0.0.2", ipSAN: true, rejects: true, server: tlsServerOpts{}},
	{name: "dns-final-dot", host: "LOCALHOST.", server: tlsServerOpts{sni: "LOCALHOST"}},
	{name: "pin", host: "localhost", pin: pinLeaf, server: tlsServerOpts{sni: "localhost", chain: chainLeaf}},
	{name: "pin-bad", host: "localhost", pin: pinWrongLeaf, rejects: true, server: tlsServerOpts{sni: "localhost", chain: chainLeaf}},
	{name: "pin-expired", host: "localhost", pin: pinLeaf, rejects: true, server: tlsServerOpts{sni: "localhost", chain: chainLeaf}},
	{name: "pin-insecure", host: "localhost", pin: pinWrongLeaf, rejects: true, server: tlsServerOpts{sni: "localhost", chain: chainLeaf}},
	{name: "pin-chain", host: "localhost", pin: pinLeaf, rejects: true, server: tlsLocalhost},
	{name: "front", host: "front.example.test", server: tlsServerOpts{sni: "front.example.test"}},
	{name: "front-insecure", host: "front.example.test", otherRoots: true, rejects: true, server: tlsLocalhost},
	{name: "certname", host: "", server: tlsLocalhost},
	{name: "insecure", host: "front.example.test", server: tlsServerOpts{sni: "front.example.test"}},
	{name: "meta", host: "localhost", server: tlsServerOpts{sni: "localhost", chain: chainMeta}},
	{name: "pin-meta", probeMode: "pin", host: "localhost", pin: pinLeaf, server: tlsServerOpts{sni: "localhost", chain: chainLeafMeta}},
	{name: "pss384", host: "localhost", rsaLeaf: true, server: tlsServerOpts{sni: "localhost", pss384: true}},
}

// tlsDoHModes are the DNS-over-HTTPS cases, run against the first fixture.
var tlsDoHModes = []tlsMode{
	{name: "doh-tls13", host: "127.0.0.1", server: tlsServerOpts{doh: true}},
	{name: "doh-tls12", host: "127.0.0.1", rejects: true, server: tlsServerOpts{doh: true, tls12: true}},
}

// argv returns the probe's mode argument.
func (m tlsMode) argv() string {
	if m.probeMode != "" {
		return m.probeMode
	}
	return m.name
}

// fits reports whether fixture's leaf has what the mode needs.
func (m tlsMode) fits(leaf *x509.Certificate) bool {
	if m.ipSAN && len(leaf.IPAddresses) == 0 {
		return false
	}
	if m.rsaLeaf && leaf.PublicKeyAlgorithm != x509.RSA {
		return false
	}
	return true
}
