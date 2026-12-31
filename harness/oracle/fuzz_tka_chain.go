// Random AUM chains for the tailnet lock ops: update batches that extend the accepted chain
// or fork from an older AUM, and their replay into a reference authority.

package oracle

import (
	"crypto/ed25519"
	"encoding/hex"
	"math/rand"

	"tailscale.com/tka"
)

// tkaChain builds update batches: linear within a batch, sometimes forking from an older
// AUM across batches, signed by keys that may or may not be trusted at that point.
type tkaChain struct {
	r      *rand.Rand
	keys   []ed25519.PrivateKey
	hashes []tka.AUMHash
	ids    [2]uint64
}

func (c *tkaChain) next(parent tka.AUMHash) tka.AUM {
	r := c.r
	a := tka.AUM{MessageKind: tka.AUMKind(1 + r.Intn(5)), PrevAUMHash: append([]byte(nil), parent[:]...)}
	switch a.MessageKind {
	case tka.AUMAddKey:
		k := edKey(r)
		c.keys = append(c.keys, k)
		a.Key = &tka.Key{Kind: tka.Key25519, Votes: uint(1 + r.Intn(3)), Public: edPub(k)}
		if oneIn(r, 4) {
			a.Key.Meta = randomMeta(r)
		}
	case tka.AUMRemoveKey, tka.AUMUpdateKey:
		a.KeyID = edPub(c.keys[r.Intn(len(c.keys))])
		if a.MessageKind == tka.AUMUpdateKey {
			v := uint(r.Intn(4))
			a.Votes = &v
			if oneIn(r, 2) {
				a.Meta = randomMeta(r)
			}
		}
	case tka.AUMCheckpoint:
		s := tka.State{DisablementValues: [][]byte{randBytes(r, 32)}, StateID1: c.ids[0], StateID2: c.ids[1]}
		if oneIn(r, 6) {
			s.StateID1++
		}
		for _, k := range c.keys[:1+r.Intn(len(c.keys))] {
			s.Keys = append(s.Keys, tka.Key{Kind: tka.Key25519, Votes: 1, Public: edPub(k)})
		}
		a.State = &s
	}
	signers := []ed25519.PrivateKey{c.keys[r.Intn(len(c.keys))]}
	if oneIn(r, 3) {
		signers = append(signers, c.keys[r.Intn(len(c.keys))])
	}
	signAUM(&a, signers...)
	c.hashes = append(c.hashes, a.Hash())
	return a
}

// tkaChainFields is a genesis and update batches, with the chain's keys and the authority
// that follows them.
func tkaChainFields(r *rand.Rand) (fields, *tkaChain, *tka.Authority) {
	c := &tkaChain{r: r, keys: []ed25519.PrivateKey{edKey(r), edKey(r)}[:1+r.Intn(2)]}
	genesis := tkaGenesis(r, c.keys)
	c.ids = [2]uint64{genesis.State.StateID1, genesis.State.StateID2}
	c.hashes = []tka.AUMHash{genesis.Hash()}
	// Follow the real head, so most batches extend the accepted chain and some fork.
	storage := tka.ChonkMem()
	auth, err := tka.Bootstrap(storage, genesis)
	if err != nil {
		panic(err)
	}
	var batches [][]byte
	for b := 1 + r.Intn(5); b > 0; b-- {
		parent := auth.Head()
		if oneIn(r, 4) {
			parent = c.hashes[r.Intn(len(c.hashes))]
		}
		var aums []tka.AUM
		var batch [][]byte
		for n := 1 + r.Intn(3); n > 0; n-- {
			a := c.next(parent)
			parent = a.Hash()
			aums = append(aums, a)
			batch = append(batch, a.Serialize())
		}
		_ = auth.Inform(storage, aums)
		batches = append(batches, appendList(nil, batch...))
	}
	return fields{values: fieldValues{
		fieldGenesis: hex.EncodeToString(genesis.Serialize()),
		fieldBatches: hex.EncodeToString(appendList(nil, batches...)),
	}}, c, auth
}

// replayTKA bootstraps the genesis and informs each batch, one result byte per batch, as
// the probe does. A non-nil rejected is the reply when the chain does not decode or exceeds a
// bound of ours.
func replayTKA(f fields) (a *tka.Authority, storage tka.Chonk, out []byte, rejected fields) {
	var g tka.AUM
	if err := g.Unserialize(unhex(f.get(fieldGenesis))); err != nil {
		return nil, nil, nil, fail("invalid")
	}
	storage = tka.ChonkMem()
	a, err := tka.Bootstrap(storage, g)
	if err != nil {
		return nil, nil, nil, fail("invalid")
	}
	use := stateUsage(*g.State)
	if use.over() {
		return nil, nil, nil, tkaLimit
	}
	for _, batch := range readList(unhex(f.get(fieldBatches))) {
		var aums []tka.AUM
		for _, enc := range readList(batch) {
			var u tka.AUM
			if err := u.Unserialize(enc); err != nil {
				return nil, nil, nil, fail("invalid")
			}
			aums = append(aums, u)
			if use.apply(u); use.over() {
				return nil, nil, nil, tkaLimit
			}
		}
		if a.Inform(storage, aums) == nil {
			out = append(out, 1)
		} else {
			out = append(out, 0)
		}
	}
	return a, storage, out, fields{}
}
