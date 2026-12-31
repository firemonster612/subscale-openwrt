// Compare tailnet lock's recovery and enrolment helpers with tka/: retroactive revocations
// on random chains with forks (signed, sometimes co-signed), wrapped pre-auth keys and their
// signature at login, and signing deeplink validation.

package oracle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"strconv"
	"strings"

	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/tkatype"
)

const (
	fieldFork     fieldName = "fork"
	fieldID       fieldName = "id"
	fieldRejected fieldName = "rejected"
	fieldWrapped  fieldName = "wrapped"
)

func init() {
	registerOp(oracleOp{
		name:        "tka_revoke",
		requestKeys: []fieldName{fieldBatches, fieldCosign, fieldFork, fieldGenesis, fieldIds, fieldSeed},
		generate:    generateTKARevoke,
		reference:   referenceTKARevoke,
	})
	registerOp(oracleOp{
		name:        "tka_authkey_wrap",
		requestKeys: []fieldName{fieldKey, fieldSeed, fieldWrap},
		generate:    generateTKAAuthkeyWrap,
		reference:   referenceTKAAuthkeyWrap,
	})
	registerOp(oracleOp{
		name:        "tka_authkey_unwrap",
		requestKeys: []fieldName{fieldNode, fieldWrapped},
		generate:    generateTKAAuthkeyUnwrap,
		reference:   referenceTKAAuthkeyUnwrap,
	})
	registerOp(oracleOp{
		name:        "tka_deeplink",
		requestKeys: []fieldName{fieldID, fieldURL},
		replyKeys:   []fieldName{fieldRejected},
		generate:    generateTKADeeplink,
		reference:   referenceTKADeeplink,
		accept:      deeplinkAcceptance,
	})
}

// revokeIDs is the KeyIDs of a revocation request: trusted keys, keys of the chain that
// may no longer be trusted, unknown ones, nil and odd lengths; sometimes every trusted key.
func revokeIDs(r *rand.Rand, c *tkaChain, a *tka.Authority) []tkatype.KeyID {
	var ids []tkatype.KeyID
	if oneIn(r, 8) {
		for _, k := range a.Keys() {
			ids = append(ids, k.Public)
		}
		return ids
	}
	for i := r.Intn(4); i > 0; i-- {
		switch r.Intn(8) {
		case 0, 1, 2:
			ids = append(ids, a.Keys()[r.Intn(len(a.Keys()))].Public)
		case 3, 4:
			ids = append(ids, edPub(c.keys[r.Intn(len(c.keys))]))
		case 5:
			ids = append(ids, randBytes(r, 32))
		case 6:
			ids = append(ids, nil)
		default:
			ids = append(ids, randBytes(r, r.Intn(40)))
		}
	}
	return ids
}

func generateTKARevoke(r *rand.Rand) fields {
	f, c, a := tkaChainFields(r)
	our := c.keys[r.Intn(len(c.keys))]
	if oneIn(r, 8) {
		our = edKey(r)
	}
	f.set(fieldSeed, hex.EncodeToString(our.Seed()))
	var ids []byte
	for _, id := range revokeIDs(r, c, a) {
		if id == nil {
			ids = append(ids, 0xff)
		} else {
			ids = append(append(ids, byte(len(id))), id...)
		}
	}
	f.set(fieldIds, hex.EncodeToString(ids))
	switch r.Intn(6) {
	case 0:
		f.set(fieldFork, hex.EncodeToString(c.hashes[r.Intn(len(c.hashes))][:]))
	case 1:
		f.set(fieldFork, hex.EncodeToString(make([]byte, 32))) // the zero hash: found
	case 2:
		f.set(fieldFork, hex.EncodeToString(randBytes(r, 32)))
	}
	switch r.Intn(4) {
	case 0:
		f.set(fieldCosign, hex.EncodeToString(c.keys[r.Intn(len(c.keys))].Seed()))
	case 1:
		f.set(fieldCosign, f.get(fieldSeed)) // already signed
	}
	return f
}

func referenceTKARevoke(f fields) fields {
	a, storage, _, rejected := replayTKA(f)
	if rejected.values != nil {
		return rejected
	}
	var ids []tkatype.KeyID
	for b := unhex(f.get(fieldIds)); len(b) > 0; {
		if b[0] == 0xff {
			ids, b = append(ids, nil), b[1:]
			continue
		}
		ids, b = append(ids, b[1:1+int(b[0])]), b[1+int(b[0]):]
	}
	var fork tka.AUMHash
	copy(fork[:], unhex(f.get(fieldFork)))
	our := nlPrivate(ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed))))
	aum, err := a.MakeRetroactiveRevocation(storage, ids, our.KeyID(), fork)
	if err != nil {
		return fail(err.Error())
	}
	aum.Signatures, _ = our.SignAUM(aum.SigHash())
	if seed, ok := f.lookup(fieldCosign); ok { // LocalBackend.TailnetLockCosignRecoveryAUM
		second := nlPrivate(ed25519.NewKeyFromSeed(unhex(seed)))
		for _, sig := range aum.Signatures {
			if bytes.Equal(sig.KeyID, second.KeyID()) {
				return fail("this node has already signed this recovery AUM")
			}
		}
		sigs, _ := second.SignAUM(aum.SigHash())
		aum.Signatures = append(aum.Signatures, sigs...)
	}
	if b := aum.Serialize(); len(b) <= tkaAUMMax {
		return encoded(b)
	}
	return tkaLimit
}

// wrapPreauthKey is LocalBackend.TailnetLockWrapPreauthKey with the credential's key given.
func wrapPreauthKey(authKey string, signer key.NLPrivate, wrap ed25519.PrivateKey) string {
	sig := tka.NodeKeySignature{SigKind: tka.SigCredential, KeyID: signer.KeyID(), WrappingPubkey: edPub(wrap)}
	sig.Signature, _ = signer.SignNKS(sig.SigHash())
	return fmt.Sprintf("%s--TL%s-%s", authKey, base64.RawStdEncoding.EncodeToString(sig.Serialize()),
		base64.RawStdEncoding.EncodeToString(wrap))
}

// wrappedVariant changes a wrapped key the way a damaged or foreign key would differ.
func wrappedVariant(r *rand.Rand, k string, signer key.NLPrivate, wrap ed25519.PrivateKey) string {
	raw := base64.RawStdEncoding.EncodeToString
	plain, suffix, _ := strings.Cut(k, "--TL")
	sig, priv, _ := strings.Cut(suffix, "-")
	switch r.Intn(12) {
	case 0:
		return plain
	case 1:
		return plain + "--TL" + sig + priv // no delimiter
	case 2:
		return plain + "--TL" + sig[:3] + "!" + sig[3:] + "-" + priv
	case 3:
		return plain + "--TL" + sig + "-" + priv[:5] + "!" + priv[5:]
	case 4: // a direct signature or a rotation, not a credential
		s := tka.NodeKeySignature{SigKind: tka.SigKind(1 + r.Intn(2)), KeyID: signer.KeyID(),
			Pubkey: nodeKeyBytes(randBytes(r, 32))}
		s.Signature, _ = signer.SignNKS(s.SigHash())
		return plain + "--TL" + raw(s.Serialize()) + "-" + priv
	case 5:
		return plain + "--TL" + sig + "-" + raw(append(append([]byte(nil), wrap...), randBytes(r, 2)...)[:63+r.Intn(3)])
	case 6:
		return plain + "--TL" + raw(randBytes(r, 1+r.Intn(40))) + "-" + priv
	case 7:
		return k + "--TL" + sig // a second suffix
	case 8:
		return plain + "--TL-" + priv
	}
	return k
}

func randomAuthKey(r *rand.Rand) string {
	id := strconv.FormatUint(r.Uint64(), 36)
	return []string{"tskey-auth-k" + id + "CNTRL-" + id + id, "tskey-auth-" + id, "plain-key"}[r.Intn(3)]
}

func generateTKAAuthkeyWrap(r *rand.Rand) fields {
	authKey := randomAuthKey(r)
	signer, wrap := edKey(r), edKey(r)
	return fields{values: fieldValues{fieldKey: hex.EncodeToString([]byte(authKey)), fieldSeed: hex.EncodeToString(signer.Seed()),
		fieldWrap: hex.EncodeToString(wrap.Seed())}}
}

func generateTKAAuthkeyUnwrap(r *rand.Rand) fields {
	authKey := randomAuthKey(r)
	signer, wrap := nlPrivate(edKey(r)), edKey(r)
	k := wrappedVariant(r, wrapPreauthKey(authKey, signer, wrap), signer, wrap)
	return fields{values: fieldValues{fieldWrapped: hex.EncodeToString([]byte(k)), fieldNode: hex.EncodeToString(randBytes(r, 32))}}
}

func referenceTKAAuthkeyWrap(f fields) fields {
	signer := nlPrivate(ed25519.NewKeyFromSeed(unhex(f.get(fieldSeed))))
	k := wrapPreauthKey(string(unhex(f.get(fieldKey))), signer, ed25519.NewKeyFromSeed(unhex(f.get(fieldWrap))))
	return encoded([]byte(k))
}

func referenceTKAAuthkeyUnwrap(f fields) (out fields) {
	authKey, isWrapped, sig, priv := tka.DecodeWrappedAuthkey(string(unhex(f.get(fieldWrapped))), logger.Discard)
	res := put16(nil, len(authKey))
	if !isWrapped {
		return encoded(res)
	}
	var node key.NodePublic
	if err := node.UnmarshalBinary(nodeKeyBytes(unhex(f.get(fieldNode)))); err != nil {
		panic(err)
	}
	defer func() { // ed25519.Sign panics on a private key of the wrong length
		if p := recover(); p != nil {
			out = fail(fmt.Sprint(p))
		}
	}()
	nks, err := tka.SignByCredential(priv, sig, node)
	if err != nil {
		return fail(err.Error())
	}
	return encoded(append(res, nks...))
}

// deeplinkFor is a sign-device deeplink with the HMAC the authority of state ID id makes,
// with the values as given (NewDeeplink refuses an empty one).
func deeplinkFor(id uint64, nk, tp, dn, os, em string) string {
	var k [8]byte
	binary.LittleEndian.PutUint64(k[:], id)
	mac := hmac.New(sha256.New, k[:])
	mac.Write([]byte(nk + tp + dn + os + em))
	v := url.Values{"nk": {nk}, "tp": {tp}, "dn": {dn}, "os": {os}, "em": {em},
		"hm": {hex.EncodeToString(mac.Sum(nil))}}
	return "tailscale://sign-device/v1/?" + v.Encode()
}

func pick(r *rand.Rand, s ...string) string { return s[r.Intn(len(s))] }

// mutateDeeplink makes one change to a part of the URL: scheme, host and port, user
// information, path, query, HMAC, fragment, or a raw byte.
func mutateDeeplink(r *rand.Rand, u string) string {
	rest := strings.TrimPrefix(u, "tailscale://sign-device/v1/")
	switch r.Intn(9) {
	case 0:
		return pick(r, "TailScale", "tailscale2", "", "1tailscale", "x+y.z", "HTTP") + ":" + strings.TrimPrefix(u, "tailscale:")
	case 1:
		return "tailscale://" + pick(r, "SIGN-DEVICE", "sign-device:80", "sign-device:", "sign-device:x",
			"sign device", "sign%2Ddevice", "sign%C3%A9device", "[::1]", "[::1]:80", "[fe80::1%25eth0]",
			"[::1%25%zz]", "[::1]x", "a[b]", "[::1", "sign-device::1", "sign-device:1:2", "<sign>", "a]b",
			"sign-device:1:", "s%7Eign") + "/v1/" + rest
	case 2:
		return "tailscale://" + pick(r, "u:p@", "u@", "u%41@", "u%zz@", "u v@", "a@b@", "é@", "u[@", "u]:p@", "u:%4@") + "sign-device/v1/" + rest
	case 3:
		return "tailscale://sign-device" + pick(r, "/v2/", "/v1", "/v1/x", "/v1/x/y", "", "/%76%31/",
			"/v1%2F/", "/%zz/", "/ v1/", "/v1/é", "//", "/v1/;", "/v%31/",
			"/v1/x y", "/v%31/x y", "/%76%31/é", "/v1/a%2Fb", "/v%31/a%2Fb c", "/v1/%00 x", "/v1 /", "/v1/x/ y") + rest
	case 4:
		p := strings.Split(rest, "&")
		i := r.Intn(len(p))
		if p[i] == "" {
			return u
		}
		switch r.Intn(6) {
		case 0:
			p = append(p[:i], p[i+1:]...)
		case 1:
			p = append([]string{strings.SplitN(p[i], "=", 2)[0] + "=x"}, p...)
		case 2:
			p[i] += pick(r, ";x=1", "&&", "&%zz=1", "&=", "+", "%20")
		case 3:
			p[i] = "%" + hex.EncodeToString([]byte(p[i][:1])) + p[i][1:]
		case 4:
			p[i] = strings.SplitN(p[i], "=", 2)[0] + "="
		default:
			p = append(p, p[i])
		}
		return "tailscale://sign-device/v1/" + strings.Join(p, "&")
	case 5:
		i := strings.Index(u, "hm=") + 3
		if i < 3 || i+64 > len(u) {
			return u
		}
		h := u[i : i+64]
		return u[:i] + pick(r, strings.ToUpper(h), h[:63], h[1:]+"0", "zz"+h[2:], h+"00", "") + u[i+64:]
	case 6:
		return u + pick(r, "#x", "#%zz", "#%41", "#", "#a#b", "#\x01", "#%2", "# é")
	case 7:
		i := r.Intn(len(u) + 1)
		return u[:i] + string(rune(pick(r, "\x00", "\x01", "\x7f", "\n", "#", "?", " ", "%", "é")[0])) + u[i:]
	}
	i := r.Intn(len(u))
	return u[:i] + u[i+1:]
}

func generateTKADeeplink(r *rand.Rand) fields {
	id := r.Uint64()
	signed := id
	if oneIn(r, 12) {
		signed = r.Uint64()
	}
	text := func() string {
		return pick(r, "node 1", "a&b=c", "x+y", "ü", "<b>", "%", "", "laptop", strconv.Itoa(r.Int()))
	}
	nk := "nodekey:" + hex.EncodeToString(randBytes(r, 32))
	tp := "tlpub:" + hex.EncodeToString(randBytes(r, 32))
	u := deeplinkFor(signed, nk, tp, text(), pick(r, "linux", "windows", "", "macOS"), text()+"@example.com")
	for n := r.Intn(4); n > 0; n-- {
		u = mutateDeeplink(r, u)
	}
	if oneIn(r, 40) {
		u += "&pad=" + strings.Repeat("a", 1024)
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], id)
	return fields{values: fieldValues{fieldURL: hex.EncodeToString([]byte(u)), fieldID: hex.EncodeToString(b[:])}}
}

func referenceTKADeeplink(f fields) fields {
	u := string(unhex(f.get(fieldURL)))
	if len(u) > 1024 {
		return tkaLimit
	}
	signer := nlPrivate(ed25519.NewKeyFromSeed(make([]byte, 32)))
	state := tka.State{Keys: []tka.Key{{Kind: tka.Key25519, Votes: 1, Public: signer.KeyID()}},
		DisablementValues: [][]byte{make([]byte, 32)}, StateID1: binary.BigEndian.Uint64(unhex(f.get(fieldID))), StateID2: 1}
	a, _, err := tka.Create(tka.ChonkMem(), state, signer)
	if err != nil {
		panic(err)
	}
	res := a.ValidateDeeplink(u)
	if !res.IsValid && malformedDeeplink(u) {
		return fields{values: fieldValues{fieldRejected: "1"}}
	}
	b, err := json.Marshal(res)
	if err != nil {
		panic(err)
	}
	return encoded(b)
}

// malformedDeeplink is a URL ours may refuse with an error text of its own: one url.Parse
// rejects, one with a byte outside RFC 3986's characters, or one whose host is escaped (and
// so never sign-device). Whether it is accepted must still match.
func malformedDeeplink(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return true
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			strings.IndexByte("-._~:/?#[]@!$&'()*+,;=%", c) >= 0) {
			return true
		}
	}
	return strings.Contains(p.Host, "%") || strings.IndexFunc(p.Host, func(r rune) bool { return r >= 0x80 }) >= 0
}

// deeplinkAcceptance reduces our answer to a refusal where the reference's is one for a
// malformed URL, so only whether it was accepted is compared.
func deeplinkAcceptance(_, want, got fields) fields {
	var res tka.DeeplinkValidationResult
	if want.get(fieldRejected) == "" || got.get(fieldHex) == "" || json.Unmarshal(unhex(got.get(fieldHex)), &res) != nil || res.IsValid {
		return got
	}
	return fields{values: fieldValues{fieldRejected: "1"}}
}
