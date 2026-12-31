// Compare tailnet lock's AUM codec, node key signature checks and authority state machine
// with tka/.

package oracle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"math/rand"

	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

func init() {
	registerOp(oracleOp{
		name:        "tka_aum",
		requestKeys: []fieldName{fieldHex},
		generate:    generateTKAAUM,
		reference:   referenceTKAAUM,
	})
	registerOp(oracleOp{
		name:        "tka_sig",
		requestKeys: []fieldName{fieldGenesis, fieldNode, fieldSig},
		generate:    generateTKASig,
		reference:   referenceTKASig,
	})
	registerOp(oracleOp{
		name:        "tka_state",
		requestKeys: []fieldName{fieldBatches, fieldGenesis},
		generate:    generateTKAState,
		reference:   referenceTKAState,
	})
}

func edKey(r *rand.Rand) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(randBytes(r, 32)) }

func edPub(k ed25519.PrivateKey) []byte { return append([]byte(nil), k[32:]...) }

func randomMeta(r *rand.Rand) map[string]string {
	words := []string{"", "name", "n", "zz", "aa", "ä", "日本", "comment", "x y"}
	m := map[string]string{}
	for i := r.Intn(4); i > 0; i-- {
		m[words[r.Intn(len(words))]] = words[r.Intn(len(words))]
	}
	if oneIn(r, 10) {
		m["big"] = string(bytes.Repeat([]byte("m"), 520))
	}
	return m
}

func randomTKAKey(r *rand.Rand) tka.Key {
	k := tka.Key{Kind: tka.Key25519, Votes: uint(1 + r.Intn(4)), Public: randBytes(r, 32)}
	switch r.Intn(12) {
	case 0:
		k.Kind = tka.KeyKind(r.Intn(3))
	case 1:
		k.Votes = []uint{0, 4096, 4097}[r.Intn(3)]
	case 2:
		k.Public = randBytes(r, r.Intn(33))
	}
	if oneIn(r, 3) {
		k.Meta = randomKeyMeta(r)
	}
	return k
}

func randomTKAState(r *rand.Rand) tka.State {
	s := tka.State{StateID1: r.Uint64() >> uint(r.Intn(64)), StateID2: uint64(r.Intn(3))}
	for i := 1 + r.Intn(3); i > 0; i-- {
		s.Keys = append(s.Keys, randomTKAKey(r))
	}
	for i := r.Intn(4); i > 0; i-- {
		s.DisablementValues = append(s.DisablementValues, randBytes(r, []int{32, 32, 32, 31, 0}[r.Intn(5)]))
	}
	switch r.Intn(8) {
	case 0:
		h := tka.AUMHash(randBytes(r, 32))
		s.LastAUMHash = &h
	case 1:
		s.Keys = append(s.Keys, s.Keys[0])
	case 2:
		if len(s.DisablementValues) > 0 {
			s.DisablementValues = append(s.DisablementValues, s.DisablementValues[0])
		}
	}
	return s
}

func randomAUM(r *rand.Rand) tka.AUM {
	a := tka.AUM{MessageKind: tka.AUMKind(1 + r.Intn(5))}
	if oneIn(r, 8) {
		a.MessageKind = tka.AUMKind(r.Intn(9))
	}
	switch r.Intn(6) {
	case 0:
	case 1:
		a.PrevAUMHash = []byte{}
	default:
		a.PrevAUMHash = randBytes(r, 32)
	}
	wild := oneIn(r, 4)
	kind := a.MessageKind
	if kind == tka.AUMAddKey || (wild && oneIn(r, 3)) {
		k := randomTKAKey(r)
		a.Key = &k
	}
	if kind == tka.AUMRemoveKey || kind == tka.AUMUpdateKey || (wild && oneIn(r, 3)) {
		a.KeyID = randBytes(r, []int{32, 32, 5}[r.Intn(3)])
	}
	if kind == tka.AUMCheckpoint || (wild && oneIn(r, 3)) {
		s := randomTKAState(r)
		a.State = &s
	}
	if (kind == tka.AUMUpdateKey && oneIn(r, 2)) || (wild && oneIn(r, 3)) {
		v := uint(r.Intn(5000))
		a.Votes = &v
	}
	if (kind == tka.AUMUpdateKey && oneIn(r, 2)) || (wild && oneIn(r, 3)) {
		a.Meta = randomKeyMeta(r)
	}
	for i := r.Intn(4); i > 0; i-- {
		a.Signatures = append(a.Signatures, tkatype.Signature{
			KeyID: randBytes(r, []int{32, 32, 32, 0}[r.Intn(4)]), Signature: randBytes(r, []int{64, 64, 64, 63}[r.Intn(4)])})
	}
	return a
}

// cborItem is one decoded CBOR data item, kept to re-encode it non-canonically.
type cborItem struct {
	major byte
	arg   uint64
	data  []byte
	kids  []cborItem
}

func parseCBOR(b []byte) (cborItem, []byte) {
	major, ai := b[0]>>5, b[0]&31
	b = b[1:]
	arg := uint64(ai)
	if ai >= 24 {
		n := 1 << (ai - 24)
		arg = 0
		for _, c := range b[:n] {
			arg = arg<<8 | uint64(c)
		}
		b = b[n:]
	}
	it := cborItem{major: major, arg: arg}
	switch major {
	case 2, 3:
		it.data, b = b[:arg], b[arg:]
	case 4, 5:
		n := arg
		if major == 5 {
			n *= 2
		}
		for i := uint64(0); i < n; i++ {
			var kid cborItem
			kid, b = parseCBOR(b)
			it.kids = append(it.kids, kid)
		}
	}
	return it, b
}

// encodeLoose writes it with randomly widened heads and shuffled map pairs, which Go's
// decoder accepts and canonicalizes away.
func encodeLoose(r *rand.Rand, it cborItem, out *bytes.Buffer) {
	ai, n := byte(it.arg), 0
	if it.major == 7 || (it.arg < 24 && !oneIn(r, 4)) {
		out.WriteByte(it.major<<5 | ai)
	} else {
		for n = 1; n < 8 && it.arg>>(8*n) != 0; n *= 2 {
		}
		if oneIn(r, 3) && n < 8 {
			n *= 2
		}
		out.WriteByte(it.major<<5 | byte(24+[]int{0, 0, 1, 0, 2, 0, 0, 0, 3}[n]))
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], it.arg)
		out.Write(b[8-n:])
	}
	out.Write(it.data)
	kids := it.kids
	if it.major == 5 {
		pairs := make([][2]cborItem, len(kids)/2)
		for i := range pairs {
			pairs[i] = [2]cborItem{kids[2*i], kids[2*i+1]}
		}
		r.Shuffle(len(pairs), func(i, j int) { pairs[i], pairs[j] = pairs[j], pairs[i] })
		kids = kids[:0:0]
		for _, p := range pairs {
			kids = append(kids, p[0], p[1])
		}
	}
	for _, k := range kids {
		encodeLoose(r, k, out)
	}
}

// looseAUM re-encodes b non-canonically, sometimes with an unknown key or a defect Go rejects.
func looseAUM(r *rand.Rand, b []byte) []byte {
	it, _ := parseCBOR(b)
	switch r.Intn(8) {
	case 0: // unknown keys are ignored
		it.kids = append(it.kids, cborItem{major: 0, arg: uint64(8 + r.Intn(30))}, cborItem{major: 2, arg: 2, data: []byte("xy")})
		it.arg++
	case 1: // duplicate key
		it.kids = append(it.kids, it.kids[0], it.kids[1])
		it.arg++
	}
	var out bytes.Buffer
	encodeLoose(r, it, &out)
	b = out.Bytes()
	switch r.Intn(12) {
	case 0:
		return b[:r.Intn(len(b))]
	case 1:
		return append(b, 0)
	case 2:
		return append([]byte{0xc0 | byte(r.Intn(4))}, b...) // tagged
	case 3:
		return append([]byte{0xbf}, append(b[1:], 0xff)...) // indefinite-length map
	}
	return b
}

func generateTKAAUM(r *rand.Rand) fields {
	if oneIn(r, 8) {
		a := bigCheckpoint(r)
		return encoded(a.Serialize())
	}
	a := randomAUM(r)
	b := a.Serialize()
	if oneIn(r, 2) {
		b = looseAUM(r, b)
	}
	return encoded(b)
}

func referenceTKAAUM(f fields) fields {
	var a tka.AUM
	if err := a.Unserialize(unhex(f.get(fieldHex))); err != nil {
		return fail("invalid")
	}
	if aumOverLimits(a) {
		return tkaLimit
	}
	h, sh := a.Hash(), a.SigHash()
	out := append(append(append([]byte(nil), a.Serialize()...), h[:]...), sh[:]...)
	return encoded(append(out, tkaValidity(a)))
}

func signAUM(a *tka.AUM, keys ...ed25519.PrivateKey) {
	h := a.SigHash()
	for _, k := range keys {
		a.Signatures = append(a.Signatures, tkatype.Signature{KeyID: edPub(k), Signature: ed25519.Sign(k, h[:])})
	}
}

// tkaGenesis is a signed checkpoint trusting trusted, as tka.Create makes.
func tkaGenesis(r *rand.Rand, trusted []ed25519.PrivateKey) tka.AUM {
	s := tka.State{DisablementValues: [][]byte{randBytes(r, 32)}, StateID1: r.Uint64(), StateID2: r.Uint64()}
	for _, k := range trusted {
		s.Keys = append(s.Keys, tka.Key{Kind: tka.Key25519, Votes: uint(1 + r.Intn(3)), Public: edPub(k)})
	}
	g := tka.AUM{MessageKind: tka.AUMCheckpoint, State: &s}
	signAUM(&g, trusted[0])
	return g
}

func nodeKeyBytes(pub []byte) []byte { return append([]byte("np"), pub...) }

func signNKS(r *rand.Rand, s *tka.NodeKeySignature, k ed25519.PrivateKey) {
	h := s.SigHash()
	s.Signature = ed25519.Sign(k, h[:])
	if oneIn(r, 12) {
		s.Signature[r.Intn(64)] ^= 1
	}
}

// nksShape is the signature chain generateTKASig builds: a direct signature or a
// credential wrapping a one-off key, then optionally rotations, each signed by the
// wrapping key.
type nksShape struct{ credential, rotated bool }

// nksShapes is drawn uniformly, so a plain direct signature comes up twice as often.
var nksShapes = [...]nksShape{{}, {rotated: true}, {credential: true, rotated: true}, {credential: true}, {}}

func generateTKASig(r *rand.Rand) fields {
	trusted := []ed25519.PrivateKey{edKey(r), edKey(r)}[:1+r.Intn(2)]
	genesis := tkaGenesis(r, trusted)
	signer := trusted[r.Intn(len(trusted))]
	if oneIn(r, 8) {
		signer = edKey(r)
	}
	node := randBytes(r, 32)
	rot := edKey(r)
	sig := &tka.NodeKeySignature{SigKind: tka.SigDirect, KeyID: edPub(signer), Pubkey: nodeKeyBytes(node)}
	if oneIn(r, 2) {
		sig.WrappingPubkey = edPub(rot)
	}
	shape := nksShapes[r.Intn(len(nksShapes))]
	if shape.credential {
		sig = &tka.NodeKeySignature{SigKind: tka.SigCredential, KeyID: edPub(signer), WrappingPubkey: edPub(rot)}
	}
	signNKS(r, sig, signer)
	if shape.rotated {
		for i := 1 + r.Intn(4); i > 0; i-- {
			node = randBytes(r, 32)
			sig = &tka.NodeKeySignature{SigKind: tka.SigRotation, Pubkey: nodeKeyBytes(node), Nested: sig}
			signNKS(r, sig, rot)
		}
	}
	b := sig.Serialize()
	switch r.Intn(10) {
	case 0:
		node = randBytes(r, 32)
	case 1:
		b = b[:r.Intn(len(b))]
	case 2:
		b = looseAUM(r, b)
	}
	return fields{values: fieldValues{
		fieldGenesis: hex.EncodeToString(genesis.Serialize()),
		fieldNode:    hex.EncodeToString(node),
		fieldSig:     hex.EncodeToString(b),
	}}
}

func referenceTKASig(f fields) fields {
	var g tka.AUM
	if err := g.Unserialize(unhex(f.get(fieldGenesis))); err != nil {
		return fail("invalid")
	}
	a, err := tka.Bootstrap(tka.ChonkMem(), g)
	if err != nil {
		return fail("invalid")
	}
	var node key.NodePublic
	if err := node.UnmarshalText([]byte("nodekey:" + f.get(fieldNode))); err != nil {
		return fail("invalid")
	}
	d, err := a.NodeKeyAuthorizedWithDetails(node, unhex(f.get(fieldSig)))
	if err != nil {
		return fields{values: fieldValues{fieldHex: "00"}}
	}
	out := []byte{1}
	if d != nil {
		out = append(out, byte(len(d.PrevNodeKeys)))
		for _, k := range d.PrevNodeKeys {
			b, _ := k.MarshalBinary() // "np" and the raw key
			out = append(out, b[2:]...)
		}
		direct := byte(0)
		if d.InitialSig.SigKind == tka.SigDirect {
			direct = 1
		}
		out = append(out, direct, byte(len(d.InitialSig.WrappingPubkey)))
		out = append(out, d.InitialSig.WrappingPubkey...)
	}
	return encoded(out)
}

func generateTKAState(r *rand.Rand) fields {
	if oneIn(r, 6) {
		return generateTKAStateLimits(r)
	}
	f, _, _ := tkaChainFields(r)
	return f
}

func referenceTKAState(f fields) fields {
	a, storage, out, rejected := replayTKA(f)
	if rejected.values != nil {
		return rejected
	}
	return encoded(appendAuthority(out, a, storage))
}

// appendAuthority appends the authority summary the probe writes after a replay or a
// compaction: the head, each key's public bytes and votes, the sync offer's ancestors,
// and the head tka.Open finds in storage (zero when it fails).
func appendAuthority(out []byte, a *tka.Authority, storage tka.Chonk) []byte {
	head := a.Head()
	out = append(append(out, head[:]...), byte(len(a.Keys())))
	for _, k := range a.Keys() {
		out = binary.BigEndian.AppendUint64(append(out, k.Public...), uint64(k.Votes))
	}
	if offer, err := a.SyncOffer(storage); err == nil {
		out = append(out, byte(len(offer.Ancestors)))
		for _, h := range offer.Ancestors {
			out = append(out, h[:]...)
		}
	}
	var reopened tka.AUMHash
	if o, err := tka.Open(storage); err == nil {
		reopened = o.Head()
	}
	return append(out, reopened[:]...)
}
