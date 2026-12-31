// Fixtures and normalization shared by the c2n certificate and netmap probes.

package scenario

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func c2nExpiredCertificate(stateDir, domain string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(24*60*60, 0),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return c2nWriteCertificate(stateDir, domain, der, "EC PRIVATE KEY", private)
}

func c2nRSACertificate(stateDir, domain string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return err
	}
	return c2nWriteCertificate(stateDir, domain, der, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
}

func c2nWriteCertificate(stateDir, domain string, cert []byte, keyType string, private []byte) error {
	certs := filepath.Join(stateDir, "certs")
	if err := os.MkdirAll(certs, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(certs, domain+".crt"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(certs, domain+".key"),
		pem.EncodeToMemory(&pem.Block{Type: keyType, Bytes: private}), 0600)
}

// Keep every NetworkMap field and the public identity of each node. Keys, listener
// ports, and Hostinfo depend on the daemon and vary between runs.
func c2nNormalizeNetmap(body string) (map[string]map[string]any, error) {
	var maps map[string]map[string]any
	if err := json.Unmarshal([]byte(body), &maps); err != nil {
		return nil, err
	}
	if maps["current"] == nil {
		return nil, fmt.Errorf("current Netmap missing")
	}
	for _, m := range maps {
		for _, field := range []string{"NodeKey", "MachineKey"} {
			if text, ok := m[field].(string); ok {
				prefix, key, _ := strings.Cut(text, ":")
				if strings.Trim(key, "0") != "" {
					m[field] = prefix + ":<key>"
				}
			}
		}
		if self, ok := m["SelfNode"].(map[string]any); ok {
			m["SelfNode"] = c2nNetmapNode(self)
		}
		if peers, ok := m["Peers"].([]any); ok {
			for i, v := range peers {
				peer, ok := v.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("invalid peer in Netmap: %v", v)
				}
				peers[i] = c2nNetmapNode(peer)
			}
		}
		if derp, ok := m["DERPMap"].(map[string]any); ok {
			if regions, ok := derp["Regions"].(map[string]any); ok {
				for _, v := range regions {
					if region, ok := v.(map[string]any); ok {
						delete(region, "Nodes")
					}
				}
			}
		}
	}
	return maps, nil
}

func c2nNetmapNode(n map[string]any) map[string]any {
	out := make(map[string]any)
	for _, key := range []string{"Name", "Addresses", "AllowedIPs", "MachineAuthorized"} {
		if v, ok := n[key]; ok {
			out[key] = v
		}
	}
	return out
}
