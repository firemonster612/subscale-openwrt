// Compare tailnet lock's changes with tka/: tka.Create's genesis, UpdateBuilder AUMs after a
// stored chain (sometimes co-signed by a second key), node key signatures of every kind with
// what signatures claim, ResignNKS of a node's old signature, and DisablementKDF.
// Keys and disablement values go to the probe as the JSON LocalAPI carries them.

package oracle

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/rand"

	"tailscale.com/tka"
	"tailscale.com/types/key"
)

const (
	fieldAdd     fieldName = "add"
	fieldDisable fieldName = "disable"
	fieldKeys    fieldName = "keys"
	fieldRemove  fieldName = "remove"
)

func init() {
	registerOp(oracleOp{
		name:        "tka_create",
		requestKeys: []fieldName{fieldDisable, fieldIds, fieldKeys, fieldSeed},
		generate:    generateTKACreate,
		reference:   referenceTKACreate,
	})
	registerOp(oracleOp{
		name:        "tka_update",
		requestKeys: []fieldName{fieldAdd, fieldChain, fieldCosign, fieldGenesis, fieldRemove, fieldSeed},
		generate:    generateTKAUpdate,
		reference:   referenceTKAUpdate,
	})
	registerOp(oracleOp{
		name:        "tka_nks_sign",
		requestKeys: []fieldName{fieldKind, fieldNested, fieldNode, fieldSeed, fieldWrap},
		generate:    generateTKANKSSign,
		reference:   referenceTKANKSSign,
	})
	registerOp(oracleOp{
		name:        "tka_nks_resign",
		requestKeys: []fieldName{fieldNode, fieldOld, fieldSeed},
		generate:    nksToResign,
		reference:   referenceTKANKSResign,
	})
	registerOp(oracleOp{
		name:        "tka_nks_claims",
		requestKeys: []fieldName{fieldSig},
		generate:    generateTKANKSClaims,
		reference:   referenceTKANKSClaims,
	})
	registerOp(oracleOp{
		name:        "tka_kdf",
		requestKeys: []fieldName{fieldSecret},
		limit:       64, // Each case makes four passes over 16 MiB on each side.
		generate:    generateTKAKDF,
		reference:   referenceTKAKDF,
	})
}

// nlPrivate is the key.NLPrivate of an ed25519 key, the signer LocalBackend uses.
func nlPrivate(k ed25519.PrivateKey) key.NLPrivate {
	var p key.NLPrivate
	if err := p.UnmarshalText([]byte("nlpriv:" + hex.EncodeToString(k))); err != nil {
		panic(err)
	}
	return p
}

func jsonHex(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// createKey is a key for an init request: usually valid, sometimes one StaticValidate rejects.
func createKey(r *rand.Rand) tka.Key {
	k := randomTKAKey(r)
	if len(k.Meta) > 0 && oneIn(r, 2) {
		k.Meta = randomMeta(r)
	}
	if metaLen(k.Meta) > 1024 {
		k.Meta = metaOfSize([]int{512, 513}[r.Intn(2)])
	}
	return k
}

func generateTKACreate(r *rand.Rand) fields {
	signer := edKey(r)
	keys := []tka.Key{{Kind: tka.Key25519, Votes: uint(1 + r.Intn(3)), Public: edPub(signer)}}
	for i := r.Intn(4); i > 0; i-- {
		keys = append(keys, createKey(r))
	}
	switch r.Intn(16) {
	case 0:
		keys = keys[1:] // the signer is not trusted
	case 1:
		keys = append(keys, keys[0])
	case 2: // past our 64 keys, and sometimes the 8 KiB AUM
		for len(keys) < 60+r.Intn(10) {
			keys = append(keys, tka.Key{Kind: tka.Key25519, Votes: 1, Public: randBytes(r, 32)})
		}
	}
	r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	var dv [][]byte
	n := 1 + r.Intn(3)
	switch r.Intn(12) {
	case 0:
		n = 0
	case 1:
		n = 33
	}
	for ; n > 0; n-- {
		dv = append(dv, randBytes(r, []int{32, 32, 32, 32, 31, 33}[r.Intn(6)]))
	}
	if len(dv) > 1 && oneIn(r, 8) {
		dv[len(dv)-1] = dv[0]
	}
	if len(dv) > 0 && oneIn(r, 16) {
		dv[r.Intn(len(dv))] = nil
	}
	ids := randBytes(r, 16)
	if oneIn(r, 4) {
		copy(ids[r.Intn(2)*8:], make([]byte, 8))
	}
	return fields{values: fieldValues{fieldSeed: hex.EncodeToString(signer.Seed()), fieldKeys: jsonHex(keys),
		fieldDisable: jsonHex(dv), fieldIds: hex.EncodeToString(ids)}}
}

func referenceTKACreate(f fields) fields {
	var keys []tka.Key
	var dv [][]byte
	if json.Unmarshal(unhex(f.get(fieldKeys)), &keys) != nil || json.Unmarshal(unhex(f.get(fieldDisable)), &dv) != nil {
		return fail("invalid")
	}
	ids := unhex(f.get(fieldIds))
	state := tka.State{Keys: keys, DisablementValues: dv,
		StateID1: binary.BigEndian.Uint64(ids[:8]), StateID2: binary.BigEndian.Uint64(ids[8:])}
	signer := nlPrivate(ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed))))
	_, genesis, err := tka.Create(tka.ChonkMem(), state, signer)
	dvOK := tka.AUM{MessageKind: tka.AUMCheckpoint, State: &tka.State{DisablementValues: dv,
		Keys: []tka.Key{{Kind: tka.Key25519, Votes: 1, Public: make([]byte, 32)}}}}
	if dvOK.StaticValidate() == nil && len(keys) > tkaMaxKeys && len(keys) <= 512 {
		return tkaLimit // our check of the key count comes after the disablement values
	}
	if err != nil {
		return fail(err.Error())
	}
	if b := genesis.Serialize(); len(b) > tkaAUMMax || stateUsage(state).over() {
		return tkaLimit // a genesis our authority could not hold
	}
	return encoded(genesis.Serialize())
}

// updateKeys is the AddKeys or RemoveKeys of a modify request: new keys, keys in state,
// unknown ones and some StaticValidate rejects.
func updateKeys(r *rand.Rand, state []tka.Key) []tka.Key {
	var out []tka.Key
	for i := r.Intn(4); i > 0; i-- {
		switch r.Intn(8) {
		case 0, 1, 2:
			if len(state) > 0 {
				out = append(out, state[r.Intn(len(state))])
				continue
			}
			fallthrough
		case 3, 4:
			out = append(out, tka.Key{Kind: tka.Key25519, Votes: uint(1 + r.Intn(3)), Public: randBytes(r, 32)})
		case 5:
			k := tka.Key{Kind: tka.Key25519, Votes: 1, Public: randBytes(r, 32), Meta: randomMeta(r)}
			out = append(out, k)
		default:
			k := randomTKAKey(r)
			if metaLen(k.Meta) > 600 {
				k.Meta = nil
			}
			out = append(out, k)
		}
	}
	return out
}

func generateTKAUpdate(r *rand.Rand) fields {
	signer := edKey(r)
	keys := []tka.Key{{Kind: tka.Key25519, Votes: 1, Public: edPub(signer)}}
	for i := r.Intn(3); i > 0; i-- {
		keys = append(keys, tka.Key{Kind: tka.Key25519, Votes: uint(1 + r.Intn(2)), Public: randBytes(r, 32)})
	}
	priv := nlPrivate(signer)
	storage := tka.ChonkMem()
	a, genesis, err := tka.Create(storage, tka.State{Keys: keys, DisablementValues: [][]byte{randBytes(r, 32)},
		StateID1: r.Uint64(), StateID2: r.Uint64()}, priv)
	if err != nil {
		panic(err)
	}
	// A chain made the way Modify makes it, long enough to need a checkpoint now and then.
	length := r.Intn(6)
	if oneIn(r, 3) {
		length = 44 + r.Intn(10)
	}
	var chain [][]byte
	for len(chain) < length {
		u := a.NewUpdater(priv)
		if oneIn(r, 3) && len(a.Keys()) > 1 {
			for _, k := range a.Keys() {
				if id, _ := k.ID(); string(id) != string(edPub(signer)) {
					_ = u.RemoveKey(id)
					break
				}
			}
		} else {
			_ = u.AddKey(tka.Key{Kind: tka.Key25519, Votes: 1, Public: randBytes(r, 32)})
		}
		aums, err := u.Finalize(storage)
		if err != nil || a.Inform(storage, aums) != nil {
			panic(err)
		}
		for _, x := range aums {
			chain = append(chain, x.Serialize())
		}
	}
	f := fields{values: fieldValues{fieldSeed: hex.EncodeToString(signer.Seed()), fieldGenesis: hex.EncodeToString(genesis.Serialize()),
		fieldChain: hex.EncodeToString(appendList(nil, chain...)), fieldAdd: jsonHex(updateKeys(r, a.Keys())),
		fieldRemove: jsonHex(updateKeys(r, a.Keys()))}}
	if oneIn(r, 3) { // a second device co-signs each update
		f.set(fieldCosign, hex.EncodeToString(randBytes(r, 32)))
	}
	return f
}

func referenceTKAUpdate(f fields) fields {
	var genesis tka.AUM
	var add, remove []tka.Key
	if genesis.Unserialize(unhex(f.get(fieldGenesis))) != nil || json.Unmarshal(unhex(f.get(fieldAdd)), &add) != nil ||
		json.Unmarshal(unhex(f.get(fieldRemove)), &remove) != nil {
		return fail("invalid")
	}
	storage := tka.ChonkMem()
	a, err := tka.Bootstrap(storage, genesis)
	if err != nil {
		return fail("invalid")
	}
	var chain []tka.AUM
	for _, enc := range readList(unhex(f.get(fieldChain))) {
		var x tka.AUM
		if x.Unserialize(enc) != nil {
			return fail("invalid")
		}
		chain = append(chain, x)
	}
	if len(chain) > 0 && a.Inform(storage, chain) != nil {
		return fail("invalid")
	}
	use := stateUsage(tka.State{Keys: a.Keys()})
	u := a.NewUpdater(nlPrivate(ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed)))))
	for _, k := range add {
		if err := u.AddKey(k); err != nil {
			return fail(err.Error())
		}
		if use.apply(tka.AUM{MessageKind: tka.AUMAddKey, Key: &k}); use.over() {
			return tkaLimit
		}
	}
	for _, k := range remove {
		id, err := k.ID()
		if err == nil {
			err = u.RemoveKey(id)
		}
		if err != nil {
			return fail(err.Error())
		}
	}
	aums, err := u.Finalize(storage)
	if err != nil {
		return fail(err.Error())
	}
	var out [][]byte
	for _, x := range aums {
		if seed, ok := f.lookup(fieldCosign); ok {
			sigs, _ := nlPrivate(ed25519.NewKeyFromSeed(unhex(seed))).SignAUM(x.SigHash())
			x.Signatures = append(x.Signatures, sigs...)
		}
		enc := x.Serialize()
		if len(enc) > tkaAUMMax {
			return tkaLimit
		}
		out = append(out, enc)
	}
	return encoded(appendList(nil, out...))
}

// nksToSign is a signature for the probe to make: a rotation over a direct signature whose
// wrapping key is the rotation's signer, or a credential certifying a key.
func generateTKAKDF(r *rand.Rand) fields {
	return fields{values: fieldValues{fieldSecret: hex.EncodeToString(randBytes(r, []int{0, 1, 31, 32, 32, 64}[r.Intn(6)]))}}
}

func referenceTKAKDF(f fields) fields {
	return encoded(tka.DisablementKDF(unhex(f.get(fieldSecret))))
}
