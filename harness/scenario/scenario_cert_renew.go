// Compare background certificate renewal: ARI timing, tls-alpn-01 through
// Funnel ingress with a dns-01 fallback, the ACME client's retry backoff, the swap to the new
// certificate while HTTPS keeps answering, reloading the cached certificate on restart, and
// renewing at start-up once the window passed while the daemon was down.

package scenario

import (
	"context"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tstest/natlab/vnet"
)

type certReply struct {
	Cert     string `json:"cert"`
	Response string `json:"response"`
}

func init() {
	register(scenarioDef{name: "cert-renew", nodes: 2, setup: certDNSSetup, run: withACME(certRenew)})
}

// renewal holds what each step needs: node1 serves node1.tail.test:443 with Funnel on, node0
// probes it over the tailnet and relays the CA's tls-alpn-01 validation as Funnel ingress.
type renewal struct {
	r       scenarioRun
	ca      *vnet.UTSACME
	ip      string
	root    string
	peerAPI string
	events  []vnet.ACMEEvent
}

func certRenew(r scenarioRun, authority *certAuthority) error {
	ctx, cancel := context.WithTimeout(r.ctx, 150*time.Second)
	defer cancel()
	a, b := r.nodes[0], r.nodes[1]
	rn := &renewal{r: r, ca: authority.ca, root: filepath.Join(a.dir, "ca.pem")}
	if err := os.WriteFile(rn.root, rn.ca.RootPEM(), 0o644); err != nil {
		return err
	}
	// Certificates 1 and 2 come due at the first probe after node1 looks them up. Cert3 is
	// not due until node1 is down for the late restart, and cert4 never is.
	rn.ca.EnableRenewal(10*time.Minute, func(domain string) ([]byte, string, error) {
		return rn.validate(ctx, domain)
	})
	rn.ca.SetARIWindow(1, vnet.ARISoon)
	rn.ca.SetARIWindow(2, vnet.ARISoon)
	st, err := b.statusWithoutPeers(ctx)
	if err != nil || st.Self == nil || len(st.Self.TailscaleIPs) == 0 {
		return fail("node1 addresses: %v %s", err, st.raw)
	}
	rn.ip = st.Self.TailscaleIPs[0]
	peerAPI, err := peerAPIURLs(ctx, b)
	if err != nil {
		return err
	}
	rn.peerAPI = peerAPI[0]
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	const renewalConfig = `{"TCP":{"443":{"HTTPS":true}},"Web":{"node1.tail.test:443":{"Handlers":{"/":{"Text":"renewal"}}}},"AllowFunnel":{"node1.tail.test:443":true}}`
	if _, _, err := s.expect(ctx, "POST", renewalConfig, "", 200); err != nil {
		return err
	}
	// Issue: dns-01 without a previous certificate, then one ARI lookup for it.
	if err := rn.serves(ctx, 1, "renewal-info cert1"); err != nil {
		return err
	}
	rn.step("issue")
	done, err := watchCertMemory(b)
	if err != nil {
		return err
	}
	// Renew: tls-alpn-01 replacing cert1, served only after the swap.
	if err := rn.renews(ctx, 1); err != nil {
		return err
	}
	rn.step("renew")
	// Outage: two 503s on newOrder retry after about 1 s and 2 s; a refused tls-alpn-01
	// then falls back to dns-01.
	rn.ca.FailOrders(2)
	rn.ca.FailALPN(1)
	if err := rn.renews(ctx, 2); err != nil {
		return err
	}
	if err := rn.backoff(); err != nil {
		return err
	}
	rn.step("outage")
	if err := recordClientMetrics(r, b, "renewal-metrics", func(name string) bool {
		return strings.HasPrefix(name, "cert_acme_") || strings.HasPrefix(name, "controlclient_setdns")
	}); err != nil {
		return err
	}
	if err := done(); err != nil {
		return err
	}
	// Restart: the cached certificate comes back without an issuance.
	if err := b.restart(ctx, b.impl); err != nil {
		return err
	}
	if err := rn.serves(ctx, 3, "renewal-info cert3"); err != nil {
		return err
	}
	rn.step("restart")
	if n := rn.ca.Issued(); n != 3 {
		return fail("restart issued certificate %d", n)
	}
	// Late restart: the first check after start-up finds cert3 due and renews it.
	b.stop()
	rn.ca.SetARIWindow(3, vnet.ARIPassed)
	if err := b.start(ctx, b.impl); err != nil {
		return err
	}
	if err := rn.serves(ctx, 4, "renewal-info cert4"); err != nil {
		return err
	}
	rn.step("late-restart")
	return nil
}

// validate dials node1's acme-tls/1 through Funnel ingress, retrying for a few seconds
// while a restarted node1 rejoins the tailnet.
func (rn *renewal) validate(ctx context.Context, domain string) ([]byte, string, error) {
	var der []byte
	var line string
	var lastErr error
	attempts := 0
	err := sys.WaitForDelay(ctx, func() (bool, error) {
		if attempts == 10 {
			return false, lastErr
		}
		attempts++
		out, runErr := sys.InNetns(ctx, rn.r.nodes[0].netns(), "python3", "-u", "-c", alpnValidation, rn.peerAPI, domain).CombinedOutput()
		fields := strings.Fields(string(out))
		if runErr == nil && len(fields) == 2 {
			var decodeErr error
			der, decodeErr = hex.DecodeString(fields[0])
			line = fields[1]
			return true, decodeErr
		}
		lastErr = fmt.Errorf("tls-alpn-01 dial: %v %s", runErr, out)
		return false, nil
	}, time.Second)
	return der, line, err
}

// probe returns the certificate number node1 serves and its HTTPS response line.
func (rn *renewal) probe(ctx context.Context) (int, string, error) {
	out, err := sys.InNetns(ctx, rn.r.nodes[0].netns(), "python3", "-u", "-c", renewalProbe, rn.ip, rn.root).CombinedOutput()
	fields := strings.SplitN(strings.TrimSpace(string(out)), " ", 2)
	if err != nil || len(fields) != 2 {
		return 0, "", fail("HTTPS probe: %v %s", err, out)
	}
	der, err := hex.DecodeString(fields[0])
	if err != nil {
		return 0, "", err
	}
	return rn.ca.CertNumber(der), fields[1], nil
}

// serves probes until node1 answers HTTPS with certificate n and the CA has logged want.
// Probe failures retry: node1 may still be starting or renewing. After a probe gets n,
// the next one waits for the lookup that probe may have started, so no probe reaches
// node1 once that lookup's window opens.
func (rn *renewal) serves(ctx context.Context, n int, want string) error {
	var line string
	var last error
	err := sys.WaitFor(ctx, func() (bool, error) {
		got, response, err := rn.probe(ctx)
		if last = err; err != nil || got != n {
			return false, nil
		}
		line = response
		return rn.logged(ctx, want), nil
	})
	if err != nil {
		return fail("waiting for cert%d and %q: %v (last probe: %v)", n, want, err, last)
	}
	rn.r.record("cert-renew.https", certReply{Cert: fmt.Sprintf("cert%d", n), Response: line})
	return nil
}

// logged reports whether the CA logs want within 2 s. The reference looks up renewal
// info during the handshake that needs it, ours just after it.
func (rn *renewal) logged(ctx context.Context, want string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		rn.events = append(rn.events, rn.ca.Events()...)
		return slices.ContainsFunc(rn.events, func(e vnet.ACMEEvent) bool { return e.Text == want }), nil
	}) == nil
}

// renews waits out certificate n's ARI window, checks the first probe after it still gets
// n while renewal runs in the background, then waits for n+1. The extra second covers
// our daemon comparing whole seconds.
func (rn *renewal) renews(ctx context.Context, n int) error {
	// Wait until the certificate's wall-clock ARI window has closed.
	time.Sleep(time.Until(rn.ca.WindowEnd(n).Add(time.Second)))
	got, line, err := rn.probe(ctx)
	if err != nil {
		return err
	}
	if got != n {
		return fail("renewal-time probe served cert%d, want cert%d", got, n)
	}
	rn.r.record("cert-renew.due", certReply{Cert: fmt.Sprintf("cert%d", got), Response: line})
	return rn.serves(ctx, n+1, fmt.Sprintf("renewal-info cert%d", n+1))
}

// backoff checks the retry gaps between the outage's three newOrder requests.
func (rn *renewal) backoff() error {
	var at []time.Time
	for _, e := range rn.events {
		if strings.HasPrefix(e.Text, "new-order replaces=cert2") {
			at = append(at, e.At)
		}
	}
	if len(at) < 3 {
		return fail("outage newOrder requests: %d", len(at))
	}
	for i, min := range []time.Duration{time.Second, 2 * time.Second} {
		if gap := at[i+1].Sub(at[i]); gap < min || gap > min+1500*time.Millisecond {
			return fail("retry %d after %v, want %v plus jitter", i+1, gap, min)
		}
	}
	rn.r.record("cert-renew.backoff", "newOrder retried after 1 s and 2 s plus jitter")
	return nil
}

// step records the CA events since the previous step, in order.
func (rn *renewal) step(name string) {
	rn.events = append(rn.events, rn.ca.Events()...)
	texts := make([]string, len(rn.events))
	for i, e := range rn.events {
		texts[i] = e.Text
	}
	rn.r.record("cert-renew.ca."+name, texts)
	rn.events = nil
}

// renewalProbe prints the leaf node1 presents (hex DER) and the HTTPS status and body.
//
//go:embed scripts/renewal_probe.py
var renewalProbe string

// alpnValidation dials node1:443 as Funnel ingress from node0, offering only acme-tls/1 as
// a CA validating tls-alpn-01 does, and prints the presented certificate and protocol.
//
//go:embed scripts/alpn_validation.py
var alpnValidation string
