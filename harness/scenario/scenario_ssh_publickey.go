// Compare signed public-key requests that enter check mode before authentication.

package scenario

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"subscale/harness/sys"

	"golang.org/x/crypto/ssh"
	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_publickey", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshPublickey)})
}

func sshPublickey(r scenarioRun) error {
	ctx, cancel := context.WithTimeout(r.ctx, 35*time.Second)
	defer cancel()
	server, client := r.nodes[0], r.nodes[1]
	var approvals atomic.Int64
	r.t.control.SetSSHActionHandler(func(w http.ResponseWriter, _ *http.Request) {
		approvals.Add(1)
		_ = json.NewEncoder(w).Encode(&tailcfg.SSHAction{Accept: true})
	})
	action := &tailcfg.SSHAction{HoldAndDelegate: r.t.url + "/machine/ssh/action/pubkey"}
	r.t.control.SetSSHPolicy(sshCheckPolicy(action))
	if err := enableSSH(ctx, r.t, r.nodes); err != nil {
		return err
	}
	ip, err := server.ipv4(ctx)
	if err != nil {
		return err
	}
	signers, err := sshPublickeySigners()
	if err != nil {
		return err
	}
	for _, signer := range signers {
		if err := sys.InNetnsThread(client.netns(), func() error {
			addr := net.JoinHostPort(ip, "22")
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			defer raw.Close()
			if err := raw.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				return err
			}
			cfg := ssh.ClientConfig{User: "session-user", HostKeyCallback: ssh.InsecureIgnoreHostKey(),
				Config: ssh.Config{Ciphers: []string{"chacha20-poly1305@openssh.com"}}}
			c, err := ssh.OracleSSHKeyClient(raw, addr, cfg, signer)
			if err != nil {
				return err
			}
			defer c.Close()
			s, err := c.NewSession()
			if err != nil {
				return err
			}
			defer s.Close()
			out, err := s.CombinedOutput("id -u")
			if err != nil || string(out) != "0\n" {
				return fmt.Errorf("mapped account: %v %q", err, out)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("%s: %w", signer.PublicKey().Type(), err)
		}
		r.record(signer.PublicKey().Type(), "check approved and mapped account verified")
	}
	if got := approvals.Load(); got != int64(len(signers)) {
		return fmt.Errorf("check mode approved %d times for %d signed keys", got, len(signers))
	}
	return nil
}

func sshPublickeySigners() ([]ssh.Signer, error) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ec, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	var signers []ssh.Signer
	for _, key := range []any{ed, ec, rsaKey, ml} {
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			return nil, err
		}
		signers = append(signers, signer)
	}
	cert := &ssh.Certificate{Key: signers[0].PublicKey(), CertType: ssh.UserCert,
		ValidBefore: ssh.CertTimeInfinity, ValidPrincipals: []string{"a-different-account"}}
	if err := cert.SignCert(rand.Reader, signers[2]); err != nil {
		return nil, err
	}
	signer, err := ssh.NewCertSigner(cert, signers[0])
	return append(signers, signer), err
}
