// Differential zstd coverage, including Tailscale's map-response encoder.

package oracle

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand"

	"github.com/klauspost/compress/zstd"
	"tailscale.com/util/zstdframe"
)

const (
	fieldMutated fieldName = "mutated"
	fieldWincap  fieldName = "wincap"
)

func init() {
	registerOp(oracleOp{
		name:        "zstd_decode",
		requestKeys: []fieldName{fieldHex, fieldMutated, fieldWincap},
		examples: []fields{{caseName: "Huffman literal stream one bit short", values: fieldValues{
			// One block of 228 literals in four 8-byte Huffman streams, the first of
			// which holds 56 bits for 57 one-bit symbols. Go rejects it; libzstd decodes it.
			fieldHex:     "28b52ffd20e4650100460e0a8010080008000800000000000000000100000000000000020000000000000002000000000000000200",
			fieldMutated: "01",
			fieldWincap:  "00040000",
		}}},
		generate:  generateZstd,
		reference: referenceZstd,
		accept:    acceptZstd,
	})
}

// Retain a bounded set of synchronous encoders, so a fuzz run measures the
// decoder rather than repeatedly allocating encoder workspaces.
type zstdEncoderKey struct {
	level            zstd.EncoderLevel
	window           int
	checksum, single bool
}

var zstdEncoders = map[zstdEncoderKey]*zstd.Encoder{}

func zstdEncode(r *rand.Rand, b []byte) []byte {
	if oneIn(r, 8) {
		return zstdframe.AppendEncode(nil, b, zstdframe.FastestCompression)
	}
	key := zstdEncoderKey{
		level:    zstd.EncoderLevel(1 + r.Intn(4)),
		window:   1 << (10 + r.Intn(14)),
		checksum: oneIn(r, 2),
		single:   oneIn(r, 3),
	}
	enc := zstdEncoders[key]
	if enc == nil {
		// Bound retained memory even with all combinations of options.
		if len(zstdEncoders) == 8 {
			for k, old := range zstdEncoders {
				old.Close()
				delete(zstdEncoders, k)
			}
		}
		var err error
		enc, err = zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1),
			zstd.WithEncoderLevel(key.level), zstd.WithWindowSize(key.window),
			zstd.WithEncoderCRC(key.checksum), zstd.WithSingleSegment(key.single),
			zstd.WithZeroFrames(true), zstd.WithLowerEncoderMem(true))
		if err != nil {
			panic(err)
		}
		zstdEncoders[key] = enc
	}
	return enc.EncodeAll(b, nil)
}

func generateZstd(r *rand.Rand) fields {
	n := r.Intn(4097)
	if oneIn(r, 32) {
		n = r.Intn(300*1024 + 1)
	}
	var b []byte
	pattern := []byte("{\"Peers\":[{\"ID\":123,\"HostName\":\"node\",\"Online\":true}],\"KeepAlive\":false}\n")
	switch r.Intn(4) {
	case 0:
		b = randBytes(r, n)
	case 1:
		pattern = []byte("repetitive tailscale map response ")
		fallthrough
	default:
		b = make([]byte, n)
		for i := range b {
			b[i] = pattern[i%len(pattern)]
		}
		// Sparse changes make long matches, varying offsets, and new literals.
		for i := 0; i < n/64; i++ {
			b[r.Intn(n)] = byte(r.Intn(256))
		}
	}
	frame := zstdEncode(r, b)
	cap := uint32(256 * 1024)
	if oneIn(r, 4) {
		cap = 1 << (10 + r.Intn(8))
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], cap)
	f := fields{values: fieldValues{fieldHex: hex.EncodeToString(frame), fieldWincap: hex.EncodeToString(size[:])}}
	if oneIn(r, 4) && len(frame) > 0 {
		frame[r.Intn(len(frame))] ^= 1 << uint(r.Intn(8))
		f.set(fieldHex, hex.EncodeToString(frame))
		f.set(fieldMutated, "01")
	}
	return f
}

func referenceZstd(f fields) fields {
	cap := binary.BigEndian.Uint32(unhex(f.get(fieldWincap)))
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(uint64(cap)), zstd.WithDecoderMaxMemory(4*1024*1024))
	if err != nil {
		panic(err)
	}
	defer dec.Close()
	out, err := dec.DecodeAll(unhex(f.get(fieldHex)), nil)
	if err == nil {
		return encoded(out)
	}
	// A mutation can break the header and window simultaneously. The two
	// decoders may detect those errors in a different order, so a mutated
	// input's errors are all called corrupt.
	if f.get(fieldMutated) != "01" && errors.Is(err, zstd.ErrWindowSizeExceeded) {
		return fail("window too large")
	}
	return fail("corrupt")
}

// acceptZstd tolerates libzstd decoding a mutated frame Go rejects. For example, libzstd's
// fast Huffman path can accept a literal stream that runs out of bits. A bit flip can also
// leave a frame valid. Whenever Go decodes the frame, the C probe must return the same bytes.
func acceptZstd(input, want, got fields) fields {
	_, wantErr := want.lookup(fieldErr)
	_, gotErr := got.lookup(fieldErr)
	if input.get(fieldMutated) == "01" && wantErr && !gotErr {
		return want
	}
	return got
}
