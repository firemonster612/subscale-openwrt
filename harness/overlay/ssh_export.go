// Test-only entry points into the pinned x/crypto SSH transport and KEX implementations.
package ssh

import (
	"bytes"
	cryptoecdh "crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"net"
)

// OracleSSHPacket runs the actual OpenSSH packet cipher with supplied padding entropy.
func OracleSSHPacket(key []byte, seq uint32, input, padding []byte, open bool) ([]byte, error) {
	c, err := newChaCha20Cipher(key, nil, nil, DirectionAlgorithms{})
	if err != nil {
		return nil, err
	}
	if open {
		return c.readCipherPacket(seq, bytes.NewReader(input))
	}
	var out bytes.Buffer
	err = c.writeCipherPacket(seq, &out, bytes.NewReader(padding), input)
	return out.Bytes(), err
}

// OracleSSHKexInit parses with the production decoder and exposes all ten name lists.
func OracleSSHKexInit(input []byte) ([]byte, error) {
	var msg kexInitMsg
	if err := Unmarshal(input, &msg); err != nil {
		return nil, err
	}
	wire := Marshal(&msg)
	return wire[17 : len(wire)-4], nil
}

type oracleSSHConn struct{ input, output []byte }

func (c *oracleSSHConn) readPacket() ([]byte, error) { return c.input, nil }
func (c *oracleSSHConn) writePacket(p []byte) error  { c.output = bytes.Clone(p); return nil }
func (c *oracleSSHConn) Close() error                { return nil }

// OracleSSHKex runs the production server KEX, then independently recovers its shared secret.
// Returned fields are V_C,V_S,I_C,I_S,K_S,Q_C,Q_S,K. want is H and six 64-byte KDF outputs.
func OracleSSHKex(seed []byte, magics [][]byte, hybrid bool, session []byte) ([][]byte, []byte, error) {
	client, err := cryptoecdh.X25519().NewPrivateKey(seed[:32])
	if err != nil {
		return nil, nil, err
	}
	qc := client.PublicKey().Bytes()
	var dk *mlkem.DecapsulationKey768
	var algorithm kexAlgorithm = &curve25519sha256{}
	if hybrid {
		dk, err = mlkem.NewDecapsulationKey768(seed[32:96])
		if err != nil {
			return nil, nil, err
		}
		qc = append(dk.EncapsulationKey().Bytes(), qc...)
		algorithm = &mlkem768WithCurve25519sha256{}
	}
	signer, err := NewSignerFromKey(ed25519.NewKeyFromSeed(seed[96:128]))
	if err != nil {
		return nil, nil, err
	}
	conn := &oracleSSHConn{input: Marshal(&kexECDHInitMsg{qc})}
	m := &handshakeMagics{magics[0], magics[1], magics[2], magics[3]}
	result, err := algorithm.Server(conn, bytes.NewReader(seed[128:]), m, signer.(AlgorithmSigner), KeyAlgoED25519)
	if err != nil {
		return nil, nil, err
	}
	var reply kexECDHReplyMsg
	if err := Unmarshal(conn.output, &reply); err != nil {
		return nil, nil, err
	}
	qs := reply.EphemeralPubKey
	peer, err := cryptoecdh.X25519().NewPublicKey(qs[len(qs)-32:])
	if err != nil {
		return nil, nil, err
	}
	secret, err := client.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	if hybrid {
		kem, err := dk.Decapsulate(qs[:mlkem.CiphertextSize768])
		if err != nil {
			return nil, nil, err
		}
		h := sha256.Sum256(append(kem, secret...))
		secret = h[:]
	}
	fields := append(magics, reply.HostKey, qc, qs, secret)
	result.SessionID = session
	want := bytes.Clone(result.H)
	for tag := byte('A'); tag <= 'F'; tag++ {
		key := make([]byte, 64)
		generateKeyMaterial(key, []byte{tag}, result)
		want = append(want, key...)
	}
	if len(want) != 416 {
		return nil, nil, errors.New("invalid oracle output")
	}
	return fields, want, nil
}

// OracleSSHKeyClient starts with publickey, which the regular client tries only
// after its initial none request. The caller owns raw if this returns an error.
func OracleSSHKeyClient(raw net.Conn, addr string, config ClientConfig, signer Signer) (*Client, error) {
	config.SetDefaults()
	c := &connection{sshConn: sshConn{conn: raw, user: config.User, clientVersion: []byte(packageVersion)}}
	version, err := exchangeVersions(raw, c.clientVersion)
	if err != nil {
		return nil, err
	}
	c.serverVersion = version
	c.transport = newClientTransport(newTransport(raw, config.Rand, true), c.clientVersion, c.serverVersion,
		&config, addr, raw.RemoteAddr())
	if err := c.transport.waitSession(); err != nil {
		return nil, err
	}
	c.sessionID, c.algorithms = c.transport.getSessionID(), c.transport.getAlgorithms()
	if err := c.transport.writePacket(Marshal(&serviceRequestMsg{serviceUserAuth})); err != nil {
		return nil, err
	}
	extensions := make(map[string][]byte)
	for {
		packet, err := c.transport.readPacket()
		if err != nil {
			return nil, err
		}
		if packet[0] != msgExtInfo {
			if err := Unmarshal(packet, new(serviceAcceptMsg)); err != nil {
				return nil, err
			}
			break
		}
		var ext extInfoMsg
		if err := Unmarshal(packet, &ext); err != nil {
			return nil, err
		}
		for i := uint32(0); i < ext.NumExtensions; i++ {
			name, rest, ok := parseString(ext.Payload)
			if !ok {
				return nil, parseError(msgExtInfo)
			}
			value, rest, ok := parseString(rest)
			if !ok {
				return nil, parseError(msgExtInfo)
			}
			extensions[string(name)], ext.Payload = value, rest
		}
	}
	result, _, err := PublicKeys(signer).auth(c.sessionID, config.User, c.transport, config.Rand, extensions)
	if err != nil {
		return nil, err
	}
	if result != authSuccess {
		return nil, errors.New("publickey authentication was refused")
	}
	c.mux = newMux(c.transport)
	return NewClient(c, c.mux.incomingChannels, c.mux.incomingRequests), nil
}
