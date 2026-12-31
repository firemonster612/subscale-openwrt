// Package oracle checks argv escaping against the pinned Go strconv implementation.
package oracle

import (
	"bytes"
	"math/rand"
	"strconv"
	"unicode/utf8"
)

func init() {
	registerOp(oracleOp{
		name:        "flag_quote",
		requestKeys: []fieldName{fieldHex},
		generate:    generateQuote,
		reference: func(f fields) fields {
			data := unhex(f.get(fieldHex))
			if bytes.ContainsRune(data, 0) {
				return fail("invalid")
			}
			return encoded([]byte(strconv.Quote(string(data))))
		},
	})
}

func generateQuote(r *rand.Rand) fields {
	pool := []rune{0x80, 0xa0, 0xad, 0x2028, 0x2029, 0x200b, 0x2066, 0xffff, 0xe0001, 0x10ffff, 0x1f600}
	var data []byte
	for count := r.Intn(65); count > 0; count-- {
		switch r.Intn(3) {
		case 0:
			data = append(data, byte(r.Intn(256)))
		case 1:
			data = utf8.AppendRune(data, rune(r.Intn(0x110000)))
		case 2:
			data = utf8.AppendRune(data, pool[r.Intn(len(pool))])
		}
	}
	return encoded(data)
}
