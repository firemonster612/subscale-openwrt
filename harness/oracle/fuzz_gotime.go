package oracle

import (
	"encoding/binary"
	"math/rand"
	"strings"
	"time"
)

// go_time compares time.Parse(RFC3339Nano) and Format exactly for RFC 3339 text:
// years 0000-9999, offsets up to ±23:59, and the fractions Go accepts in JSON
// (comma separator, more than nine digits). Malformed text and Go's looser forms
// (one-digit hours, offsets past 23:59) only have to fail.
func init() {
	registerOp(oracleOp{
		name: "go_time", requestKeys: []fieldName{fieldHex},
		examples: textCases(
			"0000-02-29T23:59:59.999999999-23:59", "0001-01-01T00:00:00Z",
			"1969-12-31T23:59:59.999999999Z", "1970-01-01T00:00:00.000000001Z",
			"2000-02-29T12:34:56,123456789123+05:45", "9999-12-31T23:59:59.000000100+23:59",
			"2026-01-02T03:04:05-00:00", "1900-02-29T00:00:00Z", "2026-09-10T00:00:60Z",
			"2026-09-10T00:00:00+99:00", "2026-09-10T00:00:00.Z"),
		generate: randomGoTime, reference: referenceGoTime,
	})
}

func textCases(texts ...string) []fields {
	cases := make([]fields, len(texts))
	for i, text := range texts {
		cases[i] = encoded([]byte(text))
	}
	return cases
}

func randomGoTime(r *rand.Rand) fields {
	local := time.Date(r.Intn(10000), time.Month(1+r.Intn(12)), 1+r.Intn(31),
		r.Intn(24), r.Intn(60), r.Intn(60), r.Intn(1e9), time.FixedZone("", (r.Intn(2879)-1439)*60))
	layout := time.RFC3339Nano
	if oneIn(r, 2) {
		layout = time.RFC3339
	}
	text := local.Format(layout)
	if oneIn(r, 10) {
		text = string(mutateCodec(r, []byte(text)))
	}
	return encoded([]byte(text))
}

func referenceGoTime(f fields) fields {
	text := string(unhex(f.get(fieldHex)))
	t, err := time.Parse(time.RFC3339Nano, text)
	// Go also accepts a non-RFC3339 hour width and offsets beyond 23:59.
	// These forms are outside the wire grammar. Comma fractions and precision
	// beyond nanoseconds are exercised because Go accepts them in JSON.
	if err != nil || len(text) < 20 || text[13] != ':' {
		return fail("invalid")
	}
	if len(text) >= 6 && !strings.HasSuffix(text, "Z") {
		zone := text[len(text)-6:]
		if zone[1:3] > "23" || zone[4:] > "59" {
			return fail("invalid")
		}
	}
	_, offset := t.Zone()
	b := binary.BigEndian.AppendUint64(nil, uint64(t.Unix()))
	b = binary.BigEndian.AppendUint32(b, uint32(t.Nanosecond()))
	b = binary.BigEndian.AppendUint16(b, uint16(offset/60))
	return encoded(t.AppendFormat(b, time.RFC3339Nano))
}
