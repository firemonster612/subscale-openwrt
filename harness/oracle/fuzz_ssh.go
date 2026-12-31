// SSH oracles call the pinned x/crypto transport, KEX and host-key verification code.

package oracle

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"math/rand"

	"golang.org/x/crypto/ssh"
)

const (
	fieldAlgorithm fieldName = "algorithm"
	fieldHash      fieldName = "hash"
	fieldHost      fieldName = "host"
	fieldIc        fieldName = "ic"
	fieldIs        fieldName = "is"
	fieldMethod    fieldName = "method"
	fieldQc        fieldName = "qc"
	fieldQs        fieldName = "qs"
	fieldSeq       fieldName = "seq"
	fieldSession   fieldName = "session"
	fieldVc        fieldName = "vc"
	fieldVs        fieldName = "vs"
	fieldWant      fieldName = "want"
)

var sshAlgorithms = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}

func sshHostkey(r *rand.Rand) fields {
	algorithm := r.Intn(4)
	var key any
	switch algorithm {
	case 0:
		key = ed25519.NewKeyFromSeed(randBytes(r, 32))
	case 1:
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), oracleEntropy{r})
		if err != nil {
			panic(err)
		}
	default:
		rsaOnce.Do(prepareRSA)
		key = rsaKeys[r.Intn(len(rsaKeys))]
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return fields{values: fieldValues{
		fieldKey:       hex.EncodeToString(der),
		fieldAlgorithm: hex.EncodeToString([]byte{byte(algorithm)}),
		fieldHash:      randomHex(r, 32),
	}}
}

func verifySSHSignature(input, _, got fields) fields {
	if got.get(fieldErr) != "" {
		return got
	}
	key, err := x509.ParsePKCS8PrivateKey(unhex(input.get(fieldKey)))
	if err != nil {
		return fail("invalid private key")
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return fail("invalid signer")
	}
	var sig ssh.Signature
	if ssh.Unmarshal(unhex(got.get(fieldHex)), &sig) != nil || sig.Format != sshAlgorithms[unhex(input.get(fieldAlgorithm))[0]] {
		return fail("invalid signature encoding")
	}
	return verified(signer.PublicKey().Verify(unhex(input.get(fieldHash)), &sig) == nil)
}

func sshPacketFields(r *rand.Rand) fields {
	n := 1 + r.Intn(34000)
	if oneIn(r, 8) {
		n = []int{1, 2, 7, 8, 9, 34995}[r.Intn(6)]
	}
	return fields{values: fieldValues{fieldKey: randomHex(r, 64), fieldSeq: randomHex(r, 4), fieldPadding: randomHex(r, 12), fieldHex: randomHex(r, n)}}
}

func sshPacketReference(f fields, open bool) fields {
	out, err := ssh.OracleSSHPacket(
		unhex(f.get(fieldKey)),
		binary.BigEndian.Uint32(unhex(f.get(fieldSeq))),
		unhex(f.get(fieldHex)),
		unhex(f.get(fieldPadding)),
		open,
	)
	if err != nil {
		return fail("invalid")
	}
	return encoded(out)
}

func sshOpenFields(r *rand.Rand) fields {
	f := sshPacketFields(r)
	f.set(fieldHex, sshPacketReference(f, false).get(fieldHex))
	p := unhex(f.get(fieldHex))
	switch r.Intn(5) {
	case 0:
		flip(r, p)
	case 1:
		p = p[:r.Intn(len(p))]
	case 2:
		p = randBytes(r, r.Intn(4097))
	}
	f.set(fieldHex, hex.EncodeToString(p))
	return f
}

func sshKexInitFields(r *rand.Rand) fields {
	b := append([]byte{20}, randBytes(r, 16)...)
	lists := []string{"mlkem768x25519-sha256,curve25519-sha256,kex-strict-c-v00@openssh.com,ext-info-c",
		"ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-256", "chacha20-poly1305@openssh.com", "chacha20-poly1305@openssh.com",
		"hmac-sha2-256", "hmac-sha2-512", "none", "none", "", ""}
	for i, s := range lists {
		if oneIn(r, 10) {
			s = ""
		}
		if i < 8 && s != "" && oneIn(r, 3) {
			s = "unknown@host," + s
		}
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = append(b, byte(r.Intn(2)), 0, 0, 0, 0)
	switch r.Intn(5) {
	case 0:
		b = b[:r.Intn(len(b))]
	case 1:
		b[0] = 99
	case 2:
		b = append(b, 1)
	}
	return encoded(b)
}

func sshKexHashFields(r *rand.Rand) fields {
	magics := [][]byte{[]byte("SSH-2.0-OpenSSH_10.0"), []byte("SSH-2.0-Tailscale"), randBytes(r, 1+r.Intn(1024)), randBytes(r, 1+r.Intn(1024))}
	method := byte(r.Intn(3))
	session := randBytes(r, 32)
	values, want, err := ssh.OracleSSHKex(randBytes(r, 160), magics, method == 0, session)
	if err != nil {
		panic(err)
	}
	f := fields{values: fieldValues{
		fieldMethod:  hex.EncodeToString([]byte{method}),
		fieldSession: hex.EncodeToString(session),
		fieldWant:    hex.EncodeToString(want),
	}}
	for i, name := range []fieldName{fieldVc, fieldVs, fieldIc, fieldIs, fieldHost, fieldQc, fieldQs, fieldSecret} {
		f.set(name, hex.EncodeToString(values[i]))
	}
	return f
}

func init() {
	registerOp(oracleOp{
		name:        "ssh_hostkey_sig",
		requestKeys: []fieldName{fieldAlgorithm, fieldHash, fieldKey},
		generate:    sshHostkey,
		reference:   func(fields) fields { return verified(true) },
		accept:      verifySSHSignature,
	})
	registerOp(oracleOp{
		name:        "ssh_packet_seal",
		requestKeys: []fieldName{fieldHex, fieldKey, fieldPadding, fieldSeq},
		generate:    sshPacketFields,
		reference:   func(f fields) fields { return sshPacketReference(f, false) },
	})
	registerOp(oracleOp{
		name:        "ssh_packet_open",
		requestKeys: []fieldName{fieldHex, fieldKey, fieldPadding, fieldSeq},
		generate:    sshOpenFields,
		reference:   func(f fields) fields { return sshPacketReference(f, true) },
	})
	registerOp(oracleOp{
		name:        "ssh_kexinit_parse",
		requestKeys: []fieldName{fieldHex},
		generate:    sshKexInitFields,
		reference: func(f fields) fields {
			b, err := ssh.OracleSSHKexInit(unhex(f.get(fieldHex)))
			if err != nil {
				return fail("invalid")
			}
			return encoded(b)
		},
	})
	registerOp(oracleOp{
		name:        "ssh_kex_hash",
		requestKeys: []fieldName{fieldHost, fieldIc, fieldIs, fieldMethod, fieldQc, fieldQs, fieldSecret, fieldSession, fieldVc, fieldVs, fieldWant},
		generate:    sshKexHashFields,
		reference:   func(f fields) fields { return fields{values: fieldValues{fieldHex: f.get(fieldWant)}} },
	})
}
