// Check HuJSON config text against the reference's hujson.Standardize.

package oracle

import (
	"math/rand"

	"github.com/tailscale/hujson"
)

func init() {
	registerOp(oracleOp{
		name:        "hujson",
		requestKeys: []fieldName{fieldHex},
		generate:    generateHuJSON,
		reference: func(f fields) fields {
			standard, err := hujson.Standardize(unhex(f.get(fieldHex)))
			if err != nil {
				return fail("invalid")
			}
			return encoded(standard)
		},
	})
}

// generateHuJSON builds JSON values with whitespace, comments and trailing commas between
// their tokens, and now and then a comma alone in brackets or a comment that never ends.
func generateHuJSON(r *rand.Rand) fields {
	budget := 30
	b := append(huExtra(r), huValue(r, 0, &budget)...)
	b = append(b, huExtra(r)...)
	switch r.Intn(16) {
	case 0:
		b = append(b, "// no newline"...)
	case 1:
		b = append(b, "/* never closed *"...)
	case 2:
		b = append(b, '/')
	}
	return encoded(b)
}

func huExtra(r *rand.Rand) []byte {
	parts := []string{" ", "\t", "\r\n", "\n", "// c\n", "//\t x\r\n", "/* c */", "/*\n\t*/", "/**/",
		"/* // */", "// /* \n", "/*/ */"}
	var b []byte
	for n := r.Intn(4); n > 0; n-- {
		b = append(b, parts[r.Intn(len(parts))]...)
	}
	return b
}

func huValue(r *rand.Rand, depth int, budget *int) []byte {
	*budget--
	if depth >= 4 || *budget <= 0 || oneIn(r, 3) {
		if oneIn(r, 8) {
			return []byte(`"a \"// not\" /* a comment */"`)
		}
		scalars := 0 // randomJSONValue gives scalars once its budget is spent
		return randomJSONValue(r, 0, &scalars)
	}
	open, end := byte('['), byte(']')
	object := oneIn(r, 2)
	if object {
		open, end = '{', '}'
	}
	b := []byte{open}
	n := r.Intn(4)
	for i := 0; i < n; i++ {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, huExtra(r)...)
		if object {
			b = append(b, quotedJSON(r)...)
			b = append(b, huExtra(r)...)
			b = append(b, ':')
			b = append(b, huExtra(r)...)
		}
		b = append(b, huValue(r, depth+1, budget)...)
		b = append(b, huExtra(r)...)
	}
	// A trailing comma is HuJSON; one alone in empty brackets is not.
	if (n > 0 && oneIn(r, 2)) || oneIn(r, 8) {
		b = append(b, ',')
		b = append(b, huExtra(r)...)
	}
	return append(b, end)
}
