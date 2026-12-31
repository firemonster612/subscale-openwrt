// Compare the kubeconfig CLI's URL interpretation with Go's net/url.

package oracle

import (
	"encoding/hex"
	"math/rand"
	"net/url"
)

func init() {
	registerOp(oracleOp{
		name:        "kubeconfig_input",
		requestKeys: []fieldName{fieldURL},
		replyKeys:   []fieldName{fieldHex},
		generate:    generateKubeconfigInput,
		reference:   referenceKubeconfigInput,
	})
}

func generateKubeconfigInput(r *rand.Rand) fields {
	schemes := []string{"", "http:", "HTTPS:", "ssh:", ":", "1http:"}
	locations := []string{"proxy", "//proxy.tail.test", "//", "//user:pass@proxy", "//proxy:8443",
		"//proxy:bad", "//proxy:99999", "//[::1]", "//[::1", "//[fe80::1%25eth0]:81",
		"//%C3%A9.test", "//%2e", "/bad%xy", "100.101.102.103", "fd7a::1234", "//user name@proxy"}
	suffixes := []string{"", "", "/", "/xyz%2F%00", "/bad%xy", "?bad=%xy", "#f%00", "#bad%xy", "\n"}
	url := schemes[r.Intn(len(schemes))] + locations[r.Intn(len(locations))] + suffixes[r.Intn(len(suffixes))]
	return fields{values: fieldValues{fieldURL: hex.EncodeToString([]byte(url))}}
}

func referenceKubeconfigInput(f fields) fields {
	arg := string(unhex(f.get(fieldURL)))
	u, err := url.Parse(arg)
	if err != nil {
		return fail("invalid")
	}
	switch u.Scheme {
	case "http", "https":
		return encoded([]byte(u.Scheme + "://\n" + u.Host))
	default:
		return encoded([]byte("https://\n" + arg))
	}
}
