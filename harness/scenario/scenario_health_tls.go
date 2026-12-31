package scenario

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

const healthTLSHost = "derp-health.test"

func init() {
	register(scenarioDef{name: "health-tls", nodes: 1, run: preparedRun(prepareHealthTLS)})
}

func prepareHealthTLS(r *scenarioRun) (bodyRun, error) {
	ca, err := harnessTLSCert("Harness CA", nil, true, healthTLSHost)
	if err != nil {
		return nil, err
	}
	valid, err := harnessTLSCert(healthTLSHost, &ca, false, healthTLSHost)
	if err != nil {
		return nil, err
	}
	intercepted, err := harnessTLSCert("Fortinet relay fixture", nil, false, healthTLSHost)
	if err != nil {
		return nil, err
	}
	rootPath := filepath.Join(r.out, "health-roots.pem")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate[0]}), 0600); err != nil {
		return nil, err
	}
	r.nodeEnv = append(r.nodeEnv, "SSL_CERT_FILE="+rootPath)
	dm := r.t.control.DERPMap.Clone()
	node := dm.Regions[1].Nodes[0]
	upstream := &url.URL{Scheme: "https", Host: fmt.Sprintf("%s:%d", bridgeIP, node.DERPPort)}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	pin := r.t.derpCertPin
	proxy.Transport = &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // Verify the known test origin by its exact certificate.
		VerifyConnection: func(c tls.ConnectionState) error {
			if fmt.Sprintf("sha256-raw:%x", sha256.Sum256(c.PeerCertificates[0].Raw)) != pin {
				return fmt.Errorf("unexpected test DERP certificate")
			}
			return nil
		},
	}}
	s, err := sys.ListenServer(bridgeIP, proxy)
	if err != nil {
		return nil, err
	}
	var intercept atomic.Bool
	intercept.Store(true)
	s.Config.ErrorLog = logger.StdLogger(logger.Discard)
	s.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if intercept.Load() {
			return &intercepted, nil
		}
		return &valid, nil
	}}
	s.StartTLS()
	r.t.cleanup = append(r.t.cleanup, func() { s.CloseClientConnections(); s.Close() })
	node.HostName, node.InsecureForTests, node.DERPPort = healthTLSHost, false, s.Listener.Addr().(*net.TCPAddr).Port
	return func(r scenarioRun) error { return healthTLS(r, dm, &intercept) }, nil
}

func healthTLS(r scenarioRun, dm *tailcfg.DERPMap, intercept *atomic.Bool) error {
	n := r.nodes[0]
	k, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	p := healthProbe{r, n, k}
	trigger := func(m *tailcfg.DERPMap, want bool) func() error {
		return func() error {
			if err := p.mapUpdate(&tailcfg.MapResponse{DERPMap: m})(); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
			defer cancel()
			// status refreshes the tracker's per-host TLS errors before the next minute tick.
			return sys.WaitFor(ctx, func() (bool, error) {
				s, err := n.status(ctx)
				for _, w := range s.Health {
					if strings.Contains(w, "likely intercepted connection") {
						return want, err
					}
				}
				return !want, err
			})
		}
	}
	if err := p.expectWithin("tls-intercepted", 9*time.Second, trigger(dm, true),
		"tls-connection-failed", "blockblame-mitm-detected"); err != nil {
		return err
	}
	intercept.Store(false)
	healthy := dm.Clone()
	healthy.Regions[1].RegionName = "Restored TLS relay"
	return p.expectWithin("tls-recovered", 9*time.Second, trigger(healthy, false))
}
