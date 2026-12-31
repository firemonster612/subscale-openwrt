// Differential construction, re-signing, and inspection of node key signatures.

package oracle

import (
	"crypto/ed25519"
	"encoding/hex"
	"math/rand"

	"tailscale.com/tka"
	"tailscale.com/types/key"
)

const (
	fieldNested fieldName = "nested"
	fieldOld    fieldName = "old"
)

func nksToSign(r *rand.Rand, kind tka.SigKind) fields {
	signer := edKey(r)
	f := fields{values: fieldValues{fieldKind: hex.EncodeToString([]byte{byte(kind)}), fieldSeed: hex.EncodeToString(signer.Seed())}}
	if kind == tka.SigCredential {
		f.set(fieldWrap, hex.EncodeToString(randBytes(r, 32)))
		return f
	}
	nl := nlPrivate(edKey(r))
	nested := tka.NodeKeySignature{SigKind: tka.SigDirect, KeyID: nl.KeyID(),
		Pubkey: nodeKeyBytes(randBytes(r, 32)), WrappingPubkey: edPub(signer)}
	nested.Signature, _ = nl.SignNKS(nested.SigHash())
	f.set(fieldNode, hex.EncodeToString(randBytes(r, 32)))
	f.set(fieldNested, hex.EncodeToString(nested.Serialize()))
	return f
}

// nksToResign is a node's old signature for ResignNKS with its lock key ("seed"): one that
// already signs the new key, a direct one naming the lock key as rotation key, a rotation
// chain of up to 16 node keys over a direct signature or a credential (a chain of 16 is cut
// to 15), or bytes that do not decode.
func nksToResign(r *rand.Rand) fields {
	lock, authority := edKey(r), nlPrivate(edKey(r))
	node := randBytes(r, 32)
	f := fields{values: fieldValues{fieldSeed: hex.EncodeToString(lock.Seed()), fieldNode: hex.EncodeToString(node)}}
	if oneIn(r, 16) {
		f.set(fieldOld, hex.EncodeToString(randBytes(r, r.Intn(64))))
		return f
	}
	sig := tka.NodeKeySignature{SigKind: tka.SigDirect, KeyID: authority.KeyID(),
		Pubkey: nodeKeyBytes(randBytes(r, 32)), WrappingPubkey: edPub(lock)}
	switch r.Intn(6) {
	case 0:
		sig.Pubkey = nodeKeyBytes(node)
	case 1:
		sig = tka.NodeKeySignature{SigKind: tka.SigCredential, KeyID: authority.KeyID(),
			WrappingPubkey: edPub(lock)}
	}
	sig.Signature, _ = authority.SignNKS(sig.SigHash())
	for links := []int{0, 1, 2, 13, 14, 15, 15}[r.Intn(7)]; links > 0; links-- {
		nested := sig
		sig = tka.NodeKeySignature{SigKind: tka.SigRotation, Pubkey: nodeKeyBytes(randBytes(r, 32)), Nested: &nested}
		sig.Signature, _ = nlPrivate(lock).SignNKS(sig.SigHash())
	}
	f.set(fieldOld, hex.EncodeToString(sig.Serialize()))
	return f
}

func generateTKANKSClaims(r *rand.Rand) fields {
	return fields{values: fieldValues{fieldSig: generateTKASig(r).get(fieldSig)}}
}

func referenceTKANKSClaims(f fields) fields {
	return nksClaims(unhex(f.get(fieldSig)))
}

func generateTKANKSSign(r *rand.Rand) fields {
	switch r.Intn(4) {
	case 0:
		return nksToSign(r, tka.SigRotation)
	case 1:
		return nksToSign(r, tka.SigCredential)
	}
	f := fields{values: fieldValues{fieldSeed: hex.EncodeToString(randBytes(r, 32)), fieldNode: hex.EncodeToString(randBytes(r, 32))}}
	switch r.Intn(4) {
	case 0: // no rotation key: nil
	case 1: // the CLI's zero NLPublic without one
		f.set(fieldWrap, hex.EncodeToString(make([]byte, 32)))
	case 2:
		f.set(fieldWrap, hex.EncodeToString(randBytes(r, 32)))
	default:
		f.set(fieldWrap, hex.EncodeToString(randBytes(r, r.Intn(33))))
	}
	return f
}

// nksClaims is what the C side reports of a signature: Pubkey, the authorizing KeyID (0xff
// without one) and the wrapping key, each after a length byte.
func nksClaims(b []byte) fields {
	var s tka.NodeKeySignature
	if s.Unserialize(b) != nil {
		return fail("invalid")
	}
	id, idErr := s.UnverifiedAuthorizingKeyID()
	wrap, _ := s.UnverifiedWrappingPublic()
	if len(s.Pubkey) > 34 || len(id) > 32 || len(wrap) > 32 {
		return fail("invalid")
	}
	out := append([]byte{byte(len(s.Pubkey))}, s.Pubkey...)
	if idErr != nil {
		out = append(out, 0xff)
	} else {
		out = append(append(out, byte(len(id))), id...)
	}
	return encoded(append(append(out, byte(len(wrap))), wrap...))
}

func referenceTKANKSResign(f fields) fields {
	var node key.NodePublic
	if err := node.UnmarshalBinary(nodeKeyBytes(unhex(f.get(fieldNode)))); err != nil {
		panic(err)
	}
	sig, err := tka.ResignNKS(nlPrivate(ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed)))), node, unhex(f.get(fieldOld)))
	claims := nksClaims(sig).withKeys("tka_nks_resign claims", []fieldName{fieldHex, fieldErr})
	if err != nil || claims.get(fieldErr) != "" {
		// A 15-key chain over a credential is not cut, and the 17 levels it gains no
		// longer decode.
		return fail("invalid")
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(sig) + claims.get(fieldHex)}}
}

func referenceTKANKSSign(f fields) fields {
	priv := nlPrivate(ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed))))
	var wrap []byte
	if w, ok := f.lookup(fieldWrap); ok {
		wrap = unhex(w)
	}
	var s tka.NodeKeySignature
	switch f.get(fieldKind) {
	case "02": // SignByCredential and ResignNKS: no KeyID, signed by the wrapping key
		var nested tka.NodeKeySignature
		if nested.Unserialize(unhex(f.get(fieldNested))) != nil {
			panic("nested")
		}
		s = tka.NodeKeySignature{SigKind: tka.SigRotation, Pubkey: nodeKeyBytes(unhex(f.get(fieldNode))), Nested: &nested}
	case "03":
		s = tka.NodeKeySignature{SigKind: tka.SigCredential, KeyID: priv.KeyID(), WrappingPubkey: wrap}
	default:
		s = tka.NodeKeySignature{SigKind: tka.SigDirect, KeyID: priv.KeyID(),
			Pubkey: nodeKeyBytes(unhex(f.get(fieldNode))), WrappingPubkey: wrap}
	}
	sig, err := priv.SignNKS(s.SigHash())
	if err != nil {
		panic(err)
	}
	s.Signature = sig
	b := s.Serialize()
	claims := nksClaims(b)
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(b) + claims.get(fieldHex)}}
}
