// Package oracle checks duration text against the pinned Go time.Duration.String.
package oracle

import (
	"encoding/binary"
	"math"
	"math/rand"
	"time"
)

func init() {
	registerOp(oracleOp{
		name:        "duration",
		requestKeys: []fieldName{fieldHex},
		generate:    generateDuration,
		reference: func(f fields) fields {
			data := unhex(f.get(fieldHex))
			if len(data) != 8 {
				return fail("invalid")
			}
			text := time.Duration(int64(binary.BigEndian.Uint64(data))).String()
			return encoded([]byte(text))
		},
	})
}

// generateDuration covers every unit: values up to 2^bits, exact unit multiples and the extremes.
func generateDuration(r *rand.Rand) fields {
	var v int64
	switch r.Intn(4) {
	case 0:
		v = r.Int63n(int64(1) << uint(r.Intn(62)+1))
	case 1:
		units := []time.Duration{time.Nanosecond, time.Microsecond, time.Millisecond, time.Second, time.Minute, time.Hour}
		v = int64(units[r.Intn(len(units))]) * int64(r.Intn(100))
	case 2:
		v = []int64{0, 1, math.MaxInt64, math.MinInt64, 999, 1000, 999999, 1000000, 999999999, 1000000000}[r.Intn(10)]
	default:
		v = r.Int63()
	}
	if oneIn(r, 4) {
		v = -v
	}
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], uint64(v))
	return encoded(data[:])
}
