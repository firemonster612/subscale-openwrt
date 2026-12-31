// Package oracle compares HTTP date parsing and Unix seconds with Go's http.ParseTime.
package oracle

import (
	"encoding/binary"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const fieldMalformed fieldName = "malformed"

var httpDateLayouts = [...]string{http.TimeFormat, time.RFC850, time.ANSIC}
var httpDateGMT = time.FixedZone("GMT", 0)

func init() {
	registerOp(oracleOp{
		name:        "http_date",
		requestKeys: []fieldName{fieldHex, fieldMalformed},
		examples:    httpDateExamples(),
		generate:    randomHTTPDate,
		reference:   referenceHTTPDate,
		accept:      acceptMalformedHTTPDate,
	})
}

func httpDateInput(text string, malformed bool) fields {
	f := encoded([]byte(text))
	if malformed {
		f.set(fieldMalformed, "01")
	}
	return f
}

func damagedHTTPDates(t time.Time, layout string) []string {
	text := t.Format(layout)
	weekdayEnd := strings.IndexAny(text, ", ")
	tomorrow := t.AddDate(0, 0, 1).Format(layout)
	wrongWeekday := tomorrow[:strings.IndexAny(tomorrow, ", ")]
	damaged := []string{
		"Bad" + text[weekdayEnd:],
		wrongWeekday + text[weekdayEnd:],
		strings.ToLower(text), strings.ToUpper(text),
		" " + text, text + " ",
		strings.Replace(text, " ", "  ", 1),
		strings.Replace(text, t.Format("15:04:05"), t.Format("15:04:")+"60", 1),
		strings.Replace(text, ":", ".", 1),
		text[:len(text)-1],
	}
	if layout != time.ANSIC {
		damaged = append(damaged, strings.TrimSuffix(text, "GMT")+"UTC")
	}
	return damaged
}

func httpDateExamples() []fields {
	var cases []fields
	for _, layout := range httpDateLayouts {
		for _, year := range []int{1969, 1970, 1999, 2000, 2038, 2068, 2069} {
			if layout == time.RFC850 && year == 2069 {
				continue // Go's two-digit window ends in 2068.
			}
			start := time.Date(year, time.January, 1, 0, 0, 0, 0, httpDateGMT)
			end := time.Date(year, time.December, 31, 23, 59, 59, 0, httpDateGMT)
			cases = append(cases, httpDateInput(start.Format(layout), false), httpDateInput(end.Format(layout), false))
		}
		for _, year := range []int{1999, 2000} {
			for month := time.January; month <= time.December; month++ {
				for _, day := range []int{1, 28, 29, 30, 31} {
					date := time.Date(year, month, day, 23, 59, 59, 0, httpDateGMT)
					if date.Month() == month {
						cases = append(cases, httpDateInput(date.Format(layout), false))
					} else {
						day28 := time.Date(year, month, 28, 23, 59, 59, 0, httpDateGMT)
						text := strings.Replace(day28.Format(layout), "28", strconv.Itoa(day), 1)
						cases = append(cases, httpDateInput(text, true))
					}
				}
			}
		}
		date := time.Date(1994, time.November, 6, 23, 59, 59, 0, httpDateGMT)
		for _, text := range damagedHTTPDates(date, layout) {
			cases = append(cases, httpDateInput(text, true))
		}
	}
	return cases
}

func randomHTTPDate(r *rand.Rand) fields {
	layout := httpDateLayouts[r.Intn(len(httpDateLayouts))]
	year := r.Intn(10000)
	if layout == time.RFC850 {
		year = 1969 + r.Intn(100)
	}
	month := time.Month(1 + r.Intn(12))
	lastDay := time.Date(year, month+1, 0, 0, 0, 0, 0, httpDateGMT).Day()
	date := time.Date(year, month, 1+r.Intn(lastDay), r.Intn(24), r.Intn(60), r.Intn(60), 0, httpDateGMT)
	if oneIn(r, 2) {
		damaged := damagedHTTPDates(date, layout)
		return httpDateInput(damaged[r.Intn(len(damaged))], true)
	}
	return httpDateInput(date.Format(layout), false)
}

func referenceHTTPDate(f fields) fields {
	date, err := http.ParseTime(string(unhex(f.get(fieldHex))))
	if err != nil {
		return fail("invalid")
	}
	return encoded(binary.BigEndian.AppendUint64(nil, uint64(date.Unix())))
}

// acceptMalformedHTTPDate lets one side accept a malformed date the other rejects: parity
// covers well-formed input, not Go's exact accept/reject set (AGENTS.md).
func acceptMalformedHTTPDate(input, want, got fields) fields {
	if input.get(fieldMalformed) != "01" {
		return got
	}
	if want.get(fieldErr) == "invalid" && len(got.get(fieldHex)) == 16 || got.get(fieldErr) == "invalid" && len(want.get(fieldHex)) == 16 {
		return want
	}
	return got
}
