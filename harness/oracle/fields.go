// Request and reply helpers every oracle op uses: random inputs, hex fields, the probe's
// reply shapes and the big-endian pieces of binary requests.

package oracle

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"slices"
)

// fieldValues is the probe wire format: names to lowercase hex, except op
// and err. Oracle code reads through fields, which checks the declared keys.
type fieldName string
type fieldValues map[fieldName]string

const (
	fieldAad      fieldName = "aad"
	fieldBatches  fieldName = "batches"
	fieldCaps     fieldName = "caps"
	fieldChain    fieldName = "chain"
	fieldCosign   fieldName = "cosign"
	fieldDomain   fieldName = "domain"
	fieldErr      fieldName = "err"
	fieldGenesis  fieldName = "genesis"
	fieldHex      fieldName = "hex"
	fieldIds      fieldName = "ids"
	fieldKey      fieldName = "key"
	fieldKind     fieldName = "kind"
	fieldLocal    fieldName = "local"
	fieldMem      fieldName = "mem"
	fieldNode     fieldName = "node"
	fieldNonce    fieldName = "nonce"
	fieldOp       fieldName = "op"
	fieldOverflow fieldName = "overflow"
	fieldPackets  fieldName = "packets"
	fieldPadding  fieldName = "padding"
	fieldPoint    fieldName = "point"
	fieldScalar   fieldName = "scalar"
	fieldSecret   fieldName = "secret"
	fieldSeed     fieldName = "seed"
	fieldSig      fieldName = "sig"
	fieldToken    fieldName = "token"
	fieldTxid     fieldName = "txid"
	fieldURL      fieldName = "url"
	fieldWrap     fieldName = "wrap"
)

type fields struct {
	values      fieldValues
	keys        []fieldName
	scope       string
	caseName    string
	generateErr error
}

func (f fields) withKeys(scope string, keys []fieldName) fields {
	f.scope, f.keys = scope, keys
	return f
}

// checkWrites checks literals and incremental writes before the runner uses them.
func (f fields) checkWrites() {
	for key := range f.values {
		f.checkKey(key)
	}
}

func (f fields) checkKey(key fieldName) {
	if f.keys == nil {
		if _, exists := f.values[key]; exists {
			return
		}
		panic(fmt.Sprintf("oracle field %q has not been set", key))
	}
	if !slices.Contains(f.keys, key) {
		panic(fmt.Sprintf("%s uses undeclared oracle field %q", f.scope, key))
	}
}

func (f fields) lookup(key fieldName) (string, bool) {
	f.checkKey(key)
	value, ok := f.values[key]
	return value, ok
}

func (f fields) get(key fieldName) string {
	value, _ := f.lookup(key)
	return value
}

func (f fields) set(key fieldName, value string) {
	if f.keys != nil {
		f.checkKey(key)
	}
	f.values[key] = value
}

// randBytes draws n bytes from r.
func randBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	_, _ = r.Read(b)
	return b
}

// oneIn reports true with probability 1/n, drawing one r.Intn(n). Generators set or vary
// an optional field with such a chance, so inputs mix common and rare shapes.
func oneIn(r *rand.Rand, n int) bool { return r.Intn(n) == 0 }

// randomHex draws n bytes from r, hex-encoded.
func randomHex(r *rand.Rand, n int) string { return hex.EncodeToString(randBytes(r, n)) }

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err) // All reference inputs come from the hex generators.
	}
	return b
}

// flip flips one random bit of b.
func flip(r *rand.Rand, b []byte) { b[r.Intn(len(b))] ^= 1 << uint(r.Intn(8)) }

// mutateCodec damages an encoded message: a flipped bit, a truncation, trailing junk or a
// replaced byte.
func mutateCodec(r *rand.Rand, b []byte) []byte {
	switch r.Intn(4) {
	case 0:
		flip(r, b)
	case 1:
		b = b[:r.Intn(len(b)+1)]
	case 2:
		b = append(b, randBytes(r, 1+r.Intn(40))...)
	case 3:
		b[r.Intn(len(b))] = byte(r.Intn(256))
	}
	return b
}

// encoded is a success reply carrying b.
func encoded(b []byte) fields { return fields{values: fieldValues{fieldHex: hex.EncodeToString(b)}} }

// fail is an error reply.
func fail(msg string) fields { return fields{values: fieldValues{fieldErr: msg}} }

func verified(ok bool) fields {
	if ok {
		return fields{values: fieldValues{fieldHex: "01"}}
	}
	return fields{values: fieldValues{fieldHex: "00"}}
}

// appendList appends items as one list: a big-endian uint16 count, then each item as a
// uint16 length and its bytes. TKA requests carry AUM chains, and batches of them, so.
func appendList(b []byte, items ...[]byte) []byte {
	b = put16(b, len(items))
	for _, item := range items {
		b = append(put16(b, len(item)), item...)
	}
	return b
}

// readList splits a list appendList wrote. Only the oracle's generators write lists, so a
// malformed one panics.
func readList(b []byte) [][]byte {
	items := make([][]byte, binary.BigEndian.Uint16(b))
	b = b[2:]
	for i := range items {
		n := 2 + int(binary.BigEndian.Uint16(b))
		items[i], b = b[2:n], b[n:]
	}
	return items
}

// appendFrame appends item with a big-endian uint32 length: the framing of each control
// map in netmap and filter requests.
func appendFrame(b, item []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(item))), item...)
}

// cutFrame splits the first frame appendFrame wrote off b; ok is false when b is too short.
func cutFrame(b []byte) (item, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, b, false
	}
	n := uint64(binary.BigEndian.Uint32(b))
	if n > uint64(len(b)-4) {
		return nil, b, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func put16(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }

func b2u(b bool) byte {
	if b {
		return 1
	}
	return 0
}
