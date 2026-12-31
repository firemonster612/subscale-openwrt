// Compare the JSON forms of tailnet lock values with encoding/json of the reference's:
// tka.AUM (the log's fallback stanza), tslockjsonv1's LogMessage (`lock log --json`, c2n)
// and tka.NodeKeySignature (LocalAPI's lock status).

package oracle

import (
	"encoding/hex"
	"encoding/json"
	"math/rand"

	"tailscale.com/feature/tailnetlock/tslockjsonv1"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
)

const fieldAum fieldName = "aum"

func init() {
	registerOp(oracleOp{
		name:        "tka_aum_json",
		requestKeys: []fieldName{fieldAum},
		generate:    generateTKAAUMJSON,
		reference:   referenceTKAAUMJSON,
	})
	registerOp(oracleOp{
		name:        "tka_nks_json",
		requestKeys: []fieldName{fieldSig},
		generate:    generateTKANKSJSON,
		reference:   referenceTKANKSJSON,
	})
}

// randomNKS is a well-formed but unsigned NodeKeySignature, nested up to depth 3.
func randomNKS(r *rand.Rand, depth int) tka.NodeKeySignature {
	s := tka.NodeKeySignature{SigKind: tka.SigKind(r.Intn(5))}
	if !oneIn(r, 3) {
		s.Pubkey = nodeKeyBytes(randBytes(r, 32))
		if oneIn(r, 8) {
			s.Pubkey = randBytes(r, 1+r.Intn(40))
		}
	}
	if oneIn(r, 2) {
		s.KeyID = randBytes(r, 32)
	}
	if !oneIn(r, 4) {
		s.Signature = randBytes(r, 64)
	}
	if oneIn(r, 3) {
		s.WrappingPubkey = randBytes(r, 32)
	}
	if depth < 3 && oneIn(r, 2) {
		n := randomNKS(r, depth+1)
		s.Nested = &n
	}
	return s
}

func generateTKANKSJSON(r *rand.Rand) fields {
	s := randomNKS(r, 0)
	return fields{values: fieldValues{fieldSig: hex.EncodeToString(s.Serialize())}}
}

func referenceTKANKSJSON(f fields) fields {
	var s tka.NodeKeySignature
	if err := s.Unserialize(unhex(f.get(fieldSig))); err != nil {
		s = tka.NodeKeySignature{} // ipnlocal shows an undecodable signature as zero
	}
	b, _ := json.Marshal(s)
	return encoded(b)
}

func generateTKAAUMJSON(r *rand.Rand) fields {
	a := randomAUM(r)
	return fields{values: fieldValues{fieldAum: hex.EncodeToString(a.Serialize())}}
}

func referenceTKAAUMJSON(f fields) fields {
	var a tka.AUM
	if err := a.Unserialize(unhex(f.get(fieldAum))); err != nil {
		return fail("invalid")
	}
	if aumOverLimits(a) {
		return tkaLimit
	}
	resp, err := tslockjsonv1.LogResponse([]ipnstate.TailnetLockUpdate{
		{Hash: a.Hash(), Change: a.MessageKind.String(), Raw: a.Serialize()}})
	if err != nil {
		return fail("invalid")
	}
	plain, _ := json.Marshal(a)
	v1, _ := json.Marshal(resp.Messages[0])
	return encoded(append(append(plain, '\n'), v1...))
}
