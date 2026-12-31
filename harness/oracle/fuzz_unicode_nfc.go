// Compare stream-safe NFC output with the pinned Go package.

package oracle

import (
	"math/rand"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

func init() {
	registerOp(oracleOp{
		name:        "unicode_nfc",
		requestKeys: []fieldName{fieldHex},
		examples: []fields{
			encoded(nil),
			encoded([]byte("A\u030a\u0301")),
			encoded([]byte("\u0958\u212b\u0344")),
			encoded([]byte("\u1100\u1161\u11a8\uac00\u11ab")),
			encoded([]byte("a" + strings.Repeat("\u0301", 30) + "\u0344")),
			encoded([]byte("\u1100\u1161\u11a8" + strings.Repeat("\u0323", 31))),
			encoded([]byte("A\u030a\xf0\x90a\u0308\xe0\x80")),
		},
		generate: generateNFC,
		reference: func(f fields) fields {
			return encoded([]byte(norm.NFC.String(string(unhex(f.get(fieldHex))))))
		},
	})
}

func generateNFC(r *rand.Rand) fields {
	var out strings.Builder
	for n := 1 + r.Intn(20); n > 0; n-- {
		switch r.Intn(8) {
		case 0:
			out.WriteRune(rune(r.Intn(utf8.MaxRune + 1)))
		case 1:
			for _, base := range []rune{0x1100, 0x1161, 0x11a8} {
				out.WriteRune(base + rune(r.Intn(19)))
			}
		case 2:
			out.WriteRune(0xac00 + rune(r.Intn(11172)))
		case 3:
			out.WriteRune(0x00c0 + rune(r.Intn(0x250)))
		case 4:
			for k := 1 + r.Intn(40); k > 0; k-- {
				out.WriteRune(0x0300 + rune(r.Intn(0x70)))
			}
		case 5:
			for k := 1 + r.Intn(4); k > 0; k-- {
				out.WriteByte(byte(r.Intn(256)))
			}
		case 6:
			out.WriteString(pick(r, "\U0001d160", "\ufb1d", "\u0f73", "\u09cb", "\U00016d68",
				"\U00011383", "\U0001e6e3", "\u212a", "\u212b", "\u0344", "\x00"))
		case 7:
			out.WriteByte(byte('A' + r.Intn(26)))
		}
	}
	return encoded([]byte(out.String()))
}
