package oracle

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"strings"
)

type textEncoding interface {
	EncodeToString([]byte) string
	DecodeString(string) ([]byte, error)
}

var rawBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)
var base64Encodings = [...]textEncoding{
	base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding,
}

// base32 (StdEncoding, no padding), base64 (Std, URL, RawStd, RawURL) and
// hex_codec (lower- and upper-case encoding) compare encoding exactly, and
// decoding exactly for every input, CR and LF included, except the base32 tails
// Go silently drops and the 0xFF bytes it reads as padding. Malformed text only
// has to fail: the partial output Go returns with an error is not compared.
func init() {
	registerOp(oracleOp{
		name: "base32", requestKeys: []fieldName{fieldHex, fieldKind},
		examples: []fields{
			encodingInput(0, false, nil), encodingInput(0, true, []byte("MY\r\n")),
			encodingInput(0, true, []byte("MZ")), encodingInput(0, true, []byte("M")),
			encodingInput(0, true, []byte("AA=")), encodingInput(0, true, []byte("aa")),
			encodingInput(0, true, []byte("MZXW6\xff\xff\xff")),
		},
		generate: func(r *rand.Rand) fields { return randomEncoding(r, []textEncoding{rawBase32}) },
		reference: func(f fields) fields {
			in, kind, decode := encodingRequest(f)
			// Go drops a final partial quantum of 1, 3 or 6 digits. Such
			// tails cannot be emitted by the encoder. C rejects them.
			// Go also reads byte 0xFF as padding, since byte(NoPadding)
			// is 0xFF. It is not base32 text, so C rejects it.
			if decode {
				if bytes.IndexByte(in, 0xff) >= 0 {
					return fail("invalid")
				}
				switch len(stripEncodingNewlines(string(in))) % 8 {
				case 1, 3, 6:
					return fail("invalid")
				}
			}
			return encodingResult(rawBase32, in, kind, decode)
		},
	})
	registerOp(oracleOp{
		name: "base64", requestKeys: []fieldName{fieldHex, fieldKind},
		examples: base64Examples(),
		generate: func(r *rand.Rand) fields { return randomEncoding(r, base64Encodings[:]) },
		reference: func(f fields) fields {
			in, kind, decode := encodingRequest(f)
			return encodingResult(base64Encodings[kind], in, kind, decode)
		},
	})
	registerOp(oracleOp{
		name: "hex_codec", requestKeys: []fieldName{fieldHex, fieldKind},
		examples: []fields{
			encodingInput(0, true, []byte("aB01fF")), encodingInput(0, true, []byte("abc")),
			encodingInput(0, true, []byte("00xz")), encodingInput(0, false, nil),
		},
		generate: func(r *rand.Rand) fields { return randomEncoding(r, []textEncoding{nil, nil}) },
		reference: func(f fields) fields {
			in, kind, decode := encodingRequest(f)
			return encodingResult(nil, in, kind, decode)
		},
	})
}

func stripEncodingNewlines(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")
}

func base64Examples() []fields {
	var cases []fields
	for i, enc := range base64Encodings {
		for _, raw := range [][]byte{nil, {0xfb}, {0xfb, 0xff}, {0xfb, 0xff, 0xfe, 0x80}} {
			cases = append(cases, encodingInput(i, false, raw), encodingInput(i, true, []byte(enc.EncodeToString(raw)+"\r\n")))
		}
		cases = append(cases, encodingInput(i, true, []byte("AA====")), encodingInput(i, true, []byte("A")))
	}
	return cases
}

func encodingInput(kind int, decode bool, in []byte) fields {
	f := encoded(in)
	f.set(fieldKind, hex.EncodeToString([]byte{byte(kind), b2u(decode)}))
	return f
}

func encodingRequest(f fields) (in []byte, kind int, decode bool) {
	flag := unhex(f.get(fieldKind))
	return unhex(f.get(fieldHex)), int(flag[0]), flag[1] == 1
}

func encodeText(enc textEncoding, in []byte, kind int) string {
	if enc != nil {
		return enc.EncodeToString(in)
	}
	s := hex.EncodeToString(in)
	if kind == 1 {
		return strings.ToUpper(s)
	}
	return s
}

func randomEncoding(r *rand.Rand, encodings []textEncoding) fields {
	kind := r.Intn(len(encodings))
	in := randBytes(r, r.Intn(257))
	if oneIn(r, 2) {
		return encodingInput(kind, false, in)
	}
	enc := encodings[kind]
	text := encodeText(enc, in, kind)
	if enc != nil && oneIn(r, 5) {
		at := r.Intn(len(text) + 1)
		text = text[:at] + "\r\n" + text[at:]
	}
	payload := []byte(text)
	if len(payload) > 0 && oneIn(r, 8) {
		payload = mutateCodec(r, payload)
	}
	return encodingInput(kind, true, payload)
}

func encodingResult(enc textEncoding, in []byte, kind int, decode bool) fields {
	if !decode {
		return encoded([]byte(encodeText(enc, in, kind)))
	}
	parse := hex.DecodeString
	if enc != nil {
		parse = enc.DecodeString
	}
	out, err := parse(string(in))
	// Malformed encoding must fail closed. Go decoders also return the
	// successfully decoded prefix on error, which is not an oracle result.
	if err != nil {
		return fail("invalid")
	}
	return encoded(out)
}
