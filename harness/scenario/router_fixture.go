// Keep the firmware's default socket, hostname and control URL inside the worker.

package scenario

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"subscale/harness/sys"
)

const (
	routerControlHost = "controlplane.tailscale.com"
	routerAuthKey     = "tskey-auth-router-contract"
	routerLogsDir     = "/var/lib/tailscale"
	routerTUN         = "tailscale0"
	routerOSHostname  = "router"
)

// startRouterNode starts node0 as the firmware runs it: default socket, logs
// directory and control URL, and the OS hostname.
func startRouterNode(r *scenarioRun, impl pairing) (*node, error) {
	if output, err := exec.CommandContext(r.ctx, "hostname", routerOSHostname).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("set worker hostname: %w: %s", err, output)
	}
	logs, err := os.MkdirTemp("", "router-logs-")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(routerLogsDir, 0700); err != nil {
		return nil, err
	}
	if err := syscall.Mount(logs, routerLogsDir, "", syscall.MS_BIND, ""); err != nil {
		return nil, fmt.Errorf("isolate default logs directory: %w", err)
	}
	n, err := newNode(0, r.out)
	if err != nil {
		return nil, err
	}
	n.defaultSocket = true
	if err := os.MkdirAll(filepath.Dir(n.socket()), 0755); err != nil {
		return nil, err
	}
	roots, err := routerControl(r.t, r.out)
	if err != nil {
		return nil, err
	}
	n.daemonFlags = []string{"--port", strconv.Itoa(defaultDaemonPort), "--state", filepath.Join(n.dir, "tailscaled.state")}
	n.env = []string{"TS_DEBUG_FIREWALL_MODE=nftables", "TS_LOGS_DIR=", "STATE_DIRECTORY=",
		"TS_PANIC_IF_HIT_MAIN_CONTROL=false", "SSL_CERT_FILE=" + roots, "NO_PROXY=" + routerControlHost}
	if err := routerCleanup(*r, n, impl, "start"); err != nil {
		return nil, err
	}
	return n, n.launch(r.ctx, impl)
}

func routerCleanup(r scenarioRun, n *node, impl pairing, phase string) error {
	bin, err := sys.ImplBinary(impl.daemon.String(), "tailscaled")
	if err != nil {
		return err
	}
	cmd := sys.InNetns(r.ctx, n.netns(), bin, "--cleanup")
	cmd.Env = append(sys.DaemonEnv(n.dir), n.env...)
	output, err := cmd.CombinedOutput()
	if writeErr := os.WriteFile(filepath.Join(n.dir, "cleanup-"+phase+".log"), output, 0644); writeErr != nil {
		return writeErr
	}
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	r.record("node0.cleanup-"+phase, code)
	if err != nil {
		return fail("tailscaled --cleanup (%s): %v: %s", phase, err, output)
	}
	return nil
}

// Serve the pinned test control on the firmware's default address using a
// worker-local hosts entry and certificate. Port 80 serves the Noise upgrade.
func routerControl(t *topology, out string) (string, error) {
	hosts, err := os.OpenFile("/etc/hosts", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return "", err
	}
	_, err = fmt.Fprintf(hosts, "\n%s %s\n", bridgeIP, routerControlHost)
	closeErr := hosts.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	roots := filepath.Join(out, "router-control.pem")
	cert, err := controlListenerCert(roots, routerControlHost)
	if err != nil {
		return "", err
	}
	t.control.ExplicitBaseURL = "https://" + routerControlHost
	t.control.InteractiveAuthKey = routerAuthKey
	for _, port := range []string{"80", "443"} {
		ln, err := net.Listen("tcp4", net.JoinHostPort(bridgeIP, port))
		if err != nil {
			return "", err
		}
		server := &http.Server{Handler: t.control, TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
		}}
		t.cleanup = append(t.cleanup, func() { server.Close(); ln.Close() })
		if port == "443" {
			go server.ServeTLS(ln, "", "")
		} else {
			go server.Serve(ln)
		}
	}
	return roots, nil
}

func controlListenerCert(roots, host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
