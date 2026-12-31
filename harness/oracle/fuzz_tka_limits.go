// Our tailnet lock bounds (src/tka/tka.h, docs/parity/tailnet-lock.md): inputs the reference accepts and
// the C code refuses with TKA_ELIMIT. The probe reports those as "limit" (validity 2 in
// tka_aum), and the reference side predicts exactly when, so a limit is never a silent pass.

package oracle

import (
	"encoding/hex"
	"math/rand"
	"strings"

	"tailscale.com/tka"
	"tailscale.com/types/tkatype"
)

// Our bounds from src/tka/tka.h; TestLimitsMatchC keeps them equal.
const (
	tkaMaxKeys   = 64
	tkaMetaArena = 2048
	tkaAUMMax    = 8192
	tkaMaxSigs   = 16
)

var tkaLimit = fail("limit")

func cborHeadLen(n int) int {
	switch {
	case n < 24:
		return 1
	case n < 256:
		return 2
	case n < 65536:
		return 3
	}
	return 5
}

// metaLen is the canonical encoding length of a key's Meta, which the state's arena holds.
func metaLen(m map[string]string) int {
	if len(m) == 0 {
		return 0
	}
	n := cborHeadLen(len(m))
	for k, v := range m {
		n += cborHeadLen(len(k)) + len(k) + cborHeadLen(len(v)) + len(v)
	}
	return n
}

// metaOfSize holds n bytes of keys and values; tka allows at most 512.
func metaOfSize(n int) map[string]string {
	return map[string]string{"m": strings.Repeat("m", n-1)}
}

// randomKeyMeta also reaches tka's 512-byte bound and our 2048-byte state arena.
func randomKeyMeta(r *rand.Rand) map[string]string {
	if oneIn(r, 8) {
		return metaOfSize([]int{512, 513, 3000}[r.Intn(3)])
	}
	return randomMeta(r)
}

// tkaUsage is an upper bound on the keys and key metadata a state holds.
type tkaUsage struct{ keys, meta int }

func (u *tkaUsage) add(k tka.Key) {
	u.keys++
	u.meta += metaLen(k.Meta)
}

func (u *tkaUsage) over() bool { return u.keys > tkaMaxKeys || u.meta > tkaMetaArena }

// apply counts what a valid update adds; removals and checkpoints only lower the real use.
func (u *tkaUsage) apply(a tka.AUM) {
	if a.StaticValidate() != nil {
		return
	}
	if a.MessageKind == tka.AUMAddKey {
		u.add(*a.Key)
	}
	if a.MessageKind == tka.AUMUpdateKey {
		u.meta += metaLen(a.Meta)
	}
}

func stateUsage(s tka.State) *tkaUsage {
	u := &tkaUsage{}
	for _, k := range s.Keys {
		u.add(k)
	}
	return u
}

func aumOverLimits(a tka.AUM) bool {
	return len(a.Serialize()) > tkaAUMMax || len(a.Signatures) > tkaMaxSigs
}

// tkaValidity is StaticValidate as the probe reports it: 1 or 0, or 2 when the checks before
// the checkpoint state pass and the state is over our bounds.
func tkaValidity(a tka.AUM) byte {
	if a.State != nil && stateUsage(*a.State).over() &&
		(a.Key == nil || a.Key.StaticValidate() == nil) &&
		(a.PrevAUMHash == nil || len(a.PrevAUMHash) > 0) {
		for _, s := range a.Signatures {
			if len(s.KeyID) != 32 || len(s.Signature) != 64 {
				return 0
			}
		}
		return 2
	}
	if a.StaticValidate() == nil {
		return 1
	}
	return 0
}

// bigCheckpoint is a well-formed checkpoint at and past our bounds on keys, key metadata,
// AUM size and signatures.
func bigCheckpoint(r *rand.Rand) tka.AUM {
	shapes := [][2]int{{3, 512}, {4, 512}, {1, 512}, {1, 513}, {1, 3000}, {14, 512}, {15, 512}, {64, 0}, {65, 0}}
	shape := shapes[r.Intn(len(shapes))]
	s := tka.State{DisablementValues: [][]byte{randBytes(r, 32)}, StateID1: r.Uint64(), StateID2: r.Uint64()}
	for i := 0; i < shape[0]; i++ {
		k := tka.Key{Kind: tka.Key25519, Votes: 1, Public: randBytes(r, 32)}
		if shape[1] > 0 {
			k.Meta = metaOfSize(shape[1])
		}
		s.Keys = append(s.Keys, k)
	}
	a := tka.AUM{MessageKind: tka.AUMCheckpoint, State: &s}
	for i := []int{1, 16, 17}[r.Intn(3)]; i > 0; i-- {
		a.Signatures = append(a.Signatures, tkatype.Signature{KeyID: randBytes(r, 32), Signature: randBytes(r, 64)})
	}
	return a
}

// generateTKAStateLimits starts from a genesis at or past our bounds and adds keys on the
// head, with and without 512 bytes of metadata, until a batch may cross them.
func generateTKAStateLimits(r *rand.Rand) fields {
	shape := [][2]int{{2, 512}, {3, 512}, {4, 512}, {63, 0}, {64, 0}, {65, 0}}[r.Intn(6)]
	signer := edKey(r)
	s := tka.State{DisablementValues: [][]byte{randBytes(r, 32)}, StateID1: r.Uint64(), StateID2: r.Uint64()}
	newKey := func(pub []byte, meta bool) tka.Key {
		k := tka.Key{Kind: tka.Key25519, Votes: 1, Public: pub}
		if meta {
			k.Meta = metaOfSize(512)
		}
		return k
	}
	s.Keys = append(s.Keys, newKey(edPub(signer), shape[1] > 0))
	for i := 1; i < shape[0]; i++ {
		s.Keys = append(s.Keys, newKey(randBytes(r, 32), shape[1] > 0))
	}
	genesis := tka.AUM{MessageKind: tka.AUMCheckpoint, State: &s}
	signAUM(&genesis, signer)
	parent := genesis.Hash()
	var batches [][]byte
	for b := 1 + r.Intn(3); b > 0; b-- {
		var batch [][]byte
		for n := 1 + r.Intn(2); n > 0; n-- {
			k := newKey(randBytes(r, 32), shape[1] > 0 && oneIn(r, 2))
			a := tka.AUM{MessageKind: tka.AUMAddKey, PrevAUMHash: append([]byte(nil), parent[:]...), Key: &k}
			signAUM(&a, signer)
			parent = a.Hash()
			batch = append(batch, a.Serialize())
		}
		batches = append(batches, appendList(nil, batch...))
	}
	return fields{values: fieldValues{fieldGenesis: hex.EncodeToString(genesis.Serialize()), fieldBatches: hex.EncodeToString(appendList(nil, batches...))}}
}
