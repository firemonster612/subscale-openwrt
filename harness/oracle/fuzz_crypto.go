// Differential cryptographic oracles use Go standard and x/crypto implementations.

package oracle

import (
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"math/big"
	"math/rand"
	"strings"
	"sync"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

const (
	fieldOutlen fieldName = "outlen"
	fieldPriv   fieldName = "priv"
	fieldPub    fieldName = "pub"
)

func init() {
	registerOp(oracleOp{
		name:        "x25519",
		requestKeys: []fieldName{fieldPoint, fieldScalar},
		generate: func(r *rand.Rand) fields {
			point := randomHex(r, 32)
			if oneIn(r, 8) {
				point = strings.Repeat("00", 32)
			}
			return fields{values: fieldValues{fieldScalar: randomHex(r, 32), fieldPoint: point}}
		},
		reference: func(f fields) fields {
			out, err := curve25519.X25519(unhex(f.get(fieldScalar)), unhex(f.get(fieldPoint)))
			if err != nil {
				return fail("invalid public key")
			}
			return encoded(out)
		},
	})
	registerOp(oracleOp{
		name:        "blake2s256",
		requestKeys: []fieldName{fieldHex},
		generate:    func(r *rand.Rand) fields { return fields{values: fieldValues{fieldHex: randomHex(r, r.Intn(4097))}} },
		reference: func(f fields) fields {
			sum := blake2s.Sum256(unhex(f.get(fieldHex)))
			return encoded(sum[:])
		},
	})
	registerOp(oracleOp{
		name:        "chacha20poly1305_seal",
		requestKeys: []fieldName{fieldAad, fieldHex, fieldKey, fieldNonce},
		generate:    generateAEAD,
		reference: func(f fields) fields {
			aead, _ := chacha20poly1305.New(unhex(f.get(fieldKey)))
			return encoded(aead.Seal(nil, unhex(f.get(fieldNonce)), unhex(f.get(fieldHex)), unhex(f.get(fieldAad))))
		},
	})
	registerOp(oracleOp{
		name:        "chacha20poly1305_open",
		requestKeys: []fieldName{fieldAad, fieldHex, fieldKey, fieldNonce},
		generate: func(r *rand.Rand) fields {
			f := generateAEAD(r)
			aead, _ := chacha20poly1305.New(unhex(f.get(fieldKey)))
			ciphertext := aead.Seal(nil, unhex(f.get(fieldNonce)), unhex(f.get(fieldHex)), unhex(f.get(fieldAad)))
			if oneIn(r, 2) {
				ciphertext[r.Intn(len(ciphertext))] ^= 1 << uint(r.Intn(8))
			}
			f.set(fieldHex, hex.EncodeToString(ciphertext))
			return f
		},
		reference: func(f fields) fields {
			aead, _ := chacha20poly1305.New(unhex(f.get(fieldKey)))
			out, err := aead.Open(nil, unhex(f.get(fieldNonce)), unhex(f.get(fieldHex)), unhex(f.get(fieldAad)))
			if err != nil {
				return fail("authentication failed")
			}
			return encoded(out)
		},
	})
}

func generateAEAD(r *rand.Rand) fields {
	return fields{values: fieldValues{
		fieldKey:   randomHex(r, 32),
		fieldNonce: randomHex(r, 12),
		fieldHex:   randomHex(r, r.Intn(2049)),
		fieldAad:   randomHex(r, r.Intn(129)),
	}}
}

func message(r *rand.Rand) fields {
	return fields{values: fieldValues{fieldHex: randomHex(r, r.Intn(8193))}}
}
func keyedMessage(r *rand.Rand) fields {
	f := message(r)
	f.set(fieldKey, randomHex(r, r.Intn(257)))
	return f
}
func hmacReference(newHash func() hash.Hash) func(fields) fields {
	return func(f fields) fields {
		h := hmac.New(newHash, unhex(f.get(fieldKey)))
		h.Write(unhex(f.get(fieldHex)))
		return encoded(h.Sum(nil))
	}
}
func newBlake() hash.Hash { h, _ := blake2s.New256(nil); return h }
func extendedAEAD(open bool) oracleOp {
	name := "xchacha20poly1305_seal"
	if open {
		name = "xchacha20poly1305_open"
	}
	makeAEAD := func(f fields) cipher.AEAD { a, _ := chacha20poly1305.NewX(unhex(f.get(fieldKey))); return a }
	return oracleOp{name: name, requestKeys: []fieldName{fieldAad, fieldHex, fieldKey, fieldNonce}, generate: func(r *rand.Rand) fields {
		f := generateAEAD(r)
		f.set(fieldNonce, randomHex(r, 24))
		if open {
			c := makeAEAD(f).Seal(nil, unhex(f.get(fieldNonce)), unhex(f.get(fieldHex)), unhex(f.get(fieldAad)))
			if oneIn(r, 2) {
				flip(r, c)
			}
			f.set(fieldHex, hex.EncodeToString(c))
		}
		return f
	}, reference: func(f fields) fields {
		a := makeAEAD(f)
		if !open {
			return encoded(a.Seal(nil, unhex(f.get(fieldNonce)), unhex(f.get(fieldHex)), unhex(f.get(fieldAad))))
		}
		out, err := a.Open(nil, unhex(f.get(fieldNonce)), unhex(f.get(fieldHex)), unhex(f.get(fieldAad)))
		if err != nil {
			return fail("authentication failed")
		}
		return encoded(out)
	}}
}
func boxKeys(f fields) (*[32]byte, *[32]byte, *[24]byte) {
	pub := new([32]byte)
	priv := new([32]byte)
	nonce := new([24]byte)
	copy(pub[:], unhex(f.get(fieldPub)))
	copy(priv[:], unhex(f.get(fieldPriv)))
	copy(nonce[:], unhex(f.get(fieldNonce)))
	return pub, priv, nonce
}
func boxOracle(open bool) oracleOp {
	name := "box_seal"
	if open {
		name = "box_open"
	}
	return oracleOp{name: name, requestKeys: []fieldName{fieldHex, fieldNonce, fieldPriv, fieldPub}, generate: func(r *rand.Rand) fields {
		// Both peers have independent keypairs; C receives the sender's secret and recipient's public key.
		peer := randBytes(r, 32)
		pub, _ := curve25519.X25519(peer, curve25519.Basepoint)
		f := fields{values: fieldValues{
			fieldPub:   hex.EncodeToString(pub),
			fieldPriv:  randomHex(r, 32),
			fieldNonce: randomHex(r, 24),
			fieldHex:   randomHex(r, r.Intn(2049)),
		}}
		if open {
			p, k, n := boxKeys(f)
			c := box.Seal(nil, unhex(f.get(fieldHex)), n, p, k)
			if oneIn(r, 2) {
				flip(r, c)
			}
			f.set(fieldHex, hex.EncodeToString(c))
		}
		return f
	}, reference: func(f fields) fields {
		p, k, n := boxKeys(f)
		if !open {
			return encoded(box.Seal(nil, unhex(f.get(fieldHex)), n, p, k))
		}
		out, ok := box.Open(nil, unhex(f.get(fieldHex)), n, p, k)
		if !ok {
			return fail("authentication failed")
		}
		return encoded(out)
	}}
}
func seedMessage(r *rand.Rand) fields { f := message(r); f.set(fieldSeed, randomHex(r, 32)); return f }
func generateEdVerify(r *rand.Rand) fields {
	f := seedMessage(r)
	key := ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed)))
	pub := append([]byte(nil), key[32:]...)
	msg := unhex(f.get(fieldHex))
	sig := ed25519.Sign(key, msg)
	if oneIn(r, 2) {
		switch r.Intn(6) {
		case 0:
			flip(r, sig)
		case 1:
			msg = append(msg, 0)
			flip(r, msg)
		case 2:
			flip(r, pub)
		case 3:
			order := unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
			carry := 0
			for i := 0; i < 32; i++ {
				carry += int(sig[32+i]) + int(order[i])
				sig[32+i] = byte(carry)
				carry >>= 8
			}
		case 4:
			copy(pub, randBytes(r, 32))
		case 5:
			copy(sig[:32], randBytes(r, 32))
		}
	}
	return fields{values: fieldValues{fieldPub: hex.EncodeToString(pub), fieldHex: hex.EncodeToString(msg), fieldSig: hex.EncodeToString(sig)}}
}

// Go may make a speculative one-byte entropy read. Do not let that change
// the seeded stream: these test signatures must reproduce across runs.
type oracleEntropy struct{ *rand.Rand }

func (r oracleEntropy) Read(p []byte) (int, error) {
	if len(p) == 1 {
		p[0] = 0
		return 1, nil
	}
	return r.Rand.Read(p)
}

var rsaOnce sync.Once
var rsaKeys []*rsa.PrivateKey

// Key construction uses a private fixed stream so an op's seed determines every request.
// math/rand is intentional here: these are disposable public test fixtures.
func prepareRSA() {
	r := rand.New(rand.NewSource(71931))
	for _, bits := range []int{2048, 3072, 4096} {
		for _, e := range []int{65537, 3} {
			prime := func() *big.Int {
				for {
					b := randBytes(r, bits/16)
					b[0] |= 0xc0
					b[len(b)-1] |= 1
					p := new(big.Int).SetBytes(b)
					if new(big.Int).Mod(new(big.Int).Sub(p, big.NewInt(1)), big.NewInt(int64(e))).Sign() != 0 && p.ProbablyPrime(32) {
						return p
					}
				}
			}
			p, q := prime(), prime()
			for p.Cmp(q) == 0 {
				q = prime()
			}
			phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
			key := &rsa.PrivateKey{
				PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: e},
				D:         new(big.Int).ModInverse(big.NewInt(int64(e)), phi),
				Primes:    []*big.Int{p, q},
			}
			if err := key.Validate(); err != nil {
				panic(err)
			}
			key.Precompute()
			rsaKeys = append(rsaKeys, key)
		}
	}
}
func init() {
	registerOp(oracleOp{
		name:        "blake2s_keyed",
		requestKeys: []fieldName{fieldHex, fieldKey, fieldOutlen},
		generate: func(r *rand.Rand) fields {
			// x/crypto exports New256 and keyed New128; arbitrary digest sizes have no Go oracle.
			keylen, outlen := r.Intn(33), 32
			if keylen > 0 && oneIn(r, 2) {
				outlen = 16
			}
			return fields{values: fieldValues{
				fieldKey:    randomHex(r, keylen),
				fieldOutlen: hex.EncodeToString([]byte{byte(outlen)}),
				fieldHex:    randomHex(r, r.Intn(4097)),
			}}
		},
		reference: func(f fields) fields {
			var h hash.Hash
			var err error
			if unhex(f.get(fieldOutlen))[0] == 16 {
				h, err = blake2s.New128(unhex(f.get(fieldKey)))
			} else {
				h, err = blake2s.New256(unhex(f.get(fieldKey)))
			}
			if err != nil {
				panic(err)
			}
			h.Write(unhex(f.get(fieldHex)))
			return encoded(h.Sum(nil))
		},
	})
	registerOp(oracleOp{
		name:        "hmac_blake2s",
		requestKeys: []fieldName{fieldHex, fieldKey},
		generate:    keyedMessage,
		reference:   hmacReference(newBlake),
	})
	registerOp(extendedAEAD(false))
	registerOp(extendedAEAD(true))
	registerOp(boxOracle(false))
	registerOp(boxOracle(true))
	registerOp(oracleOp{
		name:        "sha256",
		requestKeys: []fieldName{fieldHex},
		generate:    message,
		reference:   func(f fields) fields { s := sha256.Sum256(unhex(f.get(fieldHex))); return encoded(s[:]) },
	})
	registerOp(oracleOp{
		name:        "hmac_sha256",
		requestKeys: []fieldName{fieldHex, fieldKey},
		generate:    keyedMessage,
		reference:   hmacReference(sha256.New),
	})
	registerOp(oracleOp{
		name:        "ed25519_pubkey",
		requestKeys: []fieldName{fieldSeed},
		generate:    func(r *rand.Rand) fields { return fields{values: fieldValues{fieldSeed: randomHex(r, 32)}} },
		reference: func(f fields) fields {
			key := ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed)))
			return encoded(key[32:])
		},
	})
	registerOp(oracleOp{
		name:        "ed25519_sign",
		requestKeys: []fieldName{fieldHex, fieldSeed},
		generate:    seedMessage,
		reference: func(f fields) fields {
			return encoded(ed25519.Sign(ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed))), unhex(f.get(fieldHex))))
		},
	})
	registerOp(oracleOp{
		name:        "ed25519_verify",
		requestKeys: []fieldName{fieldHex, fieldPub, fieldSig},
		generate:    generateEdVerify,
		reference: func(f fields) fields {
			return verified(ed25519.Verify(unhex(f.get(fieldPub)), unhex(f.get(fieldHex)), unhex(f.get(fieldSig))))
		},
	})
}
