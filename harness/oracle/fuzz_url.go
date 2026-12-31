// Package oracle compares HTTP URL resolution with Go's net/url.
package oracle

import (
	"encoding/hex"
	"math/rand"
	"net/url"
	"strings"
)

func init() {
	registerOp(oracleOp{
		name:        "url_resolve",
		requestKeys: []fieldName{fieldURL, fieldHex},
		replyKeys:   []fieldName{fieldHex},
		generate:    generateURLReference,
		reference:   referenceURL,
	})
}

func generateURLReference(r *rand.Rand) fields {
	segments := []string{"", ".", "..", "file", "%2e", "a%2fb", "beta"}
	path := func() string {
		parts := make([]string, r.Intn(6))
		for i := range parts {
			parts[i] = segments[r.Intn(len(segments))]
		}
		return strings.Join(parts, "/")
	}
	suffix := []string{"", "?", "?q=one+two", "#place", "?#place", "?x=%2f#part"}
	base := "https://host.test:8443"
	if r.Intn(3) != 0 {
		base += "/" + path()
	}
	base += suffix[r.Intn(len(suffix))]
	origins := []string{"", "", "/", "//[::1]:81/", "http://other.test/"}
	origin := origins[r.Intn(len(origins))]
	ref := origin + path()
	if len(origin) <= 1 && strings.HasPrefix(ref, "//") {
		ref = "/" + ref
	}
	ref += suffix[r.Intn(len(suffix))]
	return fields{values: fieldValues{fieldURL: hex.EncodeToString([]byte(base)), fieldHex: hex.EncodeToString([]byte(ref))}}
}

func referenceURL(f fields) fields {
	base, err := url.Parse(string(unhex(f.get(fieldURL))))
	if err != nil {
		return fail("invalid")
	}
	ref, err := url.Parse(string(unhex(f.get(fieldHex))))
	if err != nil {
		return fail("invalid")
	}
	return encoded([]byte(base.ResolveReference(ref).String()))
}
