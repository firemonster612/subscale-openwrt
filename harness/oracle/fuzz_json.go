// Differential JSON generators and references use encoding/json as the spec.

package oracle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"strconv"
	"strings"
)

const fieldSplit fieldName = "split"

func init() {
	registerOp(oracleOp{
		name:        "json_tokens",
		requestKeys: []fieldName{fieldHex, fieldSplit},
		generate:    generateJSON,
		reference:   referenceJSONTokens,
	})
	registerOp(oracleOp{
		name:        "json_string",
		requestKeys: []fieldName{fieldHex},
		generate:    generateJSONString,
		reference: func(f fields) fields {
			b, err := json.Marshal(string(unhex(f.get(fieldHex))))
			if err != nil {
				panic(err)
			}
			return encoded(b)
		},
	})
}

func generateJSONString(r *rand.Rand) fields {
	b := randBytes(r, r.Intn(513))
	// Also exercise valid Unicode, including the HTML/JavaScript exceptions.
	if oneIn(r, 2) {
		b = []byte(randomJSONText(r))
		b = append(b, []byte("<>&\u2028\u2029\ufffd\b\f\x00")...)
	}
	return encoded(b)
}

func randomJSONText(r *rand.Rand) string {
	var s strings.Builder
	for n := r.Intn(40); n > 0; n-- {
		u := r.Intn(0x110000)
		if oneIn(r, 3) {
			u = r.Intn(128)
		}
		s.WriteRune(rune(u))
	}
	return s.String()
}

func quotedJSON(r *rand.Rand) []byte {
	b, _ := json.Marshal(randomJSONText(r))
	if oneIn(r, 3) {
		// These bytes are deliberately inside the quotes. Decoding must repair
		// them one byte at a time, including prefixes cut off by an escape.
		variants := []string{"\xff", "\xed\xa0\x80", "\xf0\x90", "\xe0\x80\x80", "\\ud800", "\\udc00", "\\ud834\\udd1e",
			"\\ud800\\ud800\\udc00", "\\u0000", "\\/"}
		b = append(b[:len(b)-1], []byte(variants[r.Intn(len(variants))])...)
		b = append(b, '"')
	}
	return b
}

func generateJSON(r *rand.Rand) fields {
	budget := 100
	b := randomJSONValue(r, 0, &budget)
	b = append([]byte(" \t\n"), b...)
	b = append(b, '\r', ' ')
	if oneIn(r, 4) && len(b) != 0 {
		for mutations := 1 + r.Intn(3); mutations > 0; mutations-- {
			i := r.Intn(len(b))
			switch r.Intn(3) {
			case 0:
				b[i] = byte(r.Intn(256))
			case 1:
				b = append(b[:i], b[i+1:]...)
			case 2:
				b = append(b[:i], append([]byte{byte(r.Intn(256))}, b[i:]...)...)
			}
			if len(b) == 0 {
				break
			}
		}
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(b), fieldSplit: hex.EncodeToString([]byte{byte(1 + r.Intn(255))})}}
}

func randomJSONValue(r *rand.Rand, depth int, budget *int) []byte {
	*budget--
	choice := r.Intn(8)
	if depth >= 10 || *budget <= 0 {
		choice %= 6
	}
	switch choice {
	case 0:
		return []byte("null")
	case 1:
		return []byte(strconv.FormatBool(oneIn(r, 2)))
	case 2, 3:
		return quotedJSON(r)
	case 4, 5:
		// Construct grammar directly so exponents can exceed float64's range.
		var b strings.Builder
		if oneIn(r, 2) {
			b.WriteByte('-')
		}
		if oneIn(r, 4) {
			b.WriteByte('0')
		} else {
			b.WriteByte(byte('1' + r.Intn(9)))
			for n := r.Intn(30); n > 0; n-- {
				b.WriteByte(byte('0' + r.Intn(10)))
			}
		}
		if oneIn(r, 2) {
			b.WriteByte('.')
			for n := 1 + r.Intn(20); n > 0; n-- {
				b.WriteByte(byte('0' + r.Intn(10)))
			}
		}
		if oneIn(r, 2) {
			b.WriteByte("eE"[r.Intn(2)])
			b.WriteString([]string{"", "+", "-"}[r.Intn(3)])
			fmt.Fprint(&b, r.Intn(10000))
		}
		return []byte(b.String())
	default:
		object := choice == 7
		b := []byte{'['}
		if object {
			b[0] = '{'
		}
		for i, n := 0, r.Intn(5); i < n; i++ {
			if i != 0 {
				b = append(b, ',', ' ')
			}
			if object {
				b = append(b, quotedJSON(r)...)
				b = append(b, ':', '\t')
			}
			b = append(b, randomJSONValue(r, depth+1, budget)...)
		}
		if object {
			return append(b, '}')
		}
		return append(b, ']')
	}
}

func referenceJSONTokens(f fields) fields {
	b := unhex(f.get(fieldHex))
	if !json.Valid(b) {
		return fail("invalid")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	// For objects, true means the next string is a key. Arrays use nil.
	var stack []*bool
	var out strings.Builder
	value := func() {
		if len(stack) > 0 && stack[len(stack)-1] != nil {
			*stack[len(stack)-1] = true
		}
	}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail("invalid")
		}
		switch v := t.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				value()
				if v == '{' {
					key := true
					stack = append(stack, &key)
					out.WriteString("O\n")
				} else {
					stack = append(stack, nil)
					out.WriteString("A\n")
				}
			case '}', ']':
				stack = stack[:len(stack)-1]
				if v == '}' {
					out.WriteString("o\n")
				} else {
					out.WriteString("a\n")
				}
			}
		case string:
			if len(stack) > 0 && stack[len(stack)-1] != nil && *stack[len(stack)-1] {
				out.WriteByte('K')
				*stack[len(stack)-1] = false
			} else {
				out.WriteByte('S')
				value()
			}
			out.WriteString(hex.EncodeToString([]byte(v)))
			out.WriteByte('\n')
		case json.Number:
			fmt.Fprintf(&out, "N%s\n", v)
			value()
		case bool:
			if v {
				out.WriteString("T\n")
			} else {
				out.WriteString("F\n")
			}
			value()
		case nil:
			out.WriteString("Z\n")
			value()
		}
	}
	return encoded([]byte(out.String()))
}
