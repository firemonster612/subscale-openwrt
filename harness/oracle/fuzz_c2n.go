// Compare c2n request parsing, routing and response encoding with feature/c2n and
// ipnlocal's handler table.

package oracle

import (
	"bytes"
	"io"
	"math/rand"
	"net/http"

	"tailscale.com/ipn/ipnlocal"
)

func init() {
	registerOp(oracleOp{
		name:        "c2n_request",
		requestKeys: []fieldName{fieldHex},
		generate:    generateC2N,
		reference:   referenceC2N,
	})
}

// Paths whose answer needs no backend: /echo, unknown paths (400), and routes
// registered for another method (405).
var c2nTargets = []string{"/echo", "/echo?x=1&y=%20", "/ech%6F", "/echo/", "/tls-cert-status",
	"/netfilter-kind", "/sockstats", "/unknown", "/debug/x", "/"}

var c2nBodies = []string{"", "hello", "<html><body>", " \n<!DOCTYPE html>x", "<B>", "<br/>",
	"\x89PNG\r\n\x1a\nxxxx", "%PDF-1.4", "<?xml version=\"1.0\"?>", "\xef\xbb\xbfhi", "\xfe\xff\x00h",
	"RIFF\x00\x00\x00\x00WEBPVP8 ", "\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom",
	"GIF89a", "kind=nftables", "{\"a\":1}"}

func generateC2N(r *rand.Rand) fields {
	method := []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}[r.Intn(6)]
	target := c2nTargets[r.Intn(len(c2nTargets))]
	switch target {
	case "/tls-cert-status":
		if method == "GET" {
			method = "POST"
		}
	case "/netfilter-kind", "/sockstats":
		if method == "POST" {
			method = "GET"
		}
	}
	body := []byte(c2nBodies[r.Intn(len(c2nBodies))])
	if oneIn(r, 3) {
		body = randBytes(r, r.Intn(700))
	}
	req, err := http.NewRequest(method, "http://unused"+target, nil)
	if err != nil {
		panic(err)
	}
	if len(body) > 0 || oneIn(r, 2) {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		if oneIn(r, 4) {
			req.ContentLength = 0 // unknown length: chunked when the body is not empty
		}
	}
	if oneIn(r, 3) {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		panic(err)
	}
	p := wire.Bytes()
	if oneIn(r, 10) {
		p = p[:r.Intn(bytes.Index(p, []byte("\r\n\r\n"))+3)] // an incomplete head
	}
	return encoded(p)
}

func referenceC2N(f fields) fields {
	out, ok := ipnlocal.OracleC2N(unhex(f.get(fieldHex)))
	if !ok {
		return fail("invalid")
	}
	return encoded(out)
}
