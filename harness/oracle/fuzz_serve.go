// Package oracle compares ServeConfig wire encoding against the pinned ipn types.
package oracle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"

	"tailscale.com/ipn"
)

func init() {
	registerOp(oracleOp{
		name:        "serve_config",
		requestKeys: []fieldName{fieldHex},
		generate:    generateServe,
		reference:   referenceServe,
	})
}

func generateServe(r *rand.Rand) fields {
	value := func() any {
		return []any{nil, map[string]any{}, map[string]any{"HTTP": true},
			map[string]any{"HTTPS": true, "ProxyProtocol": r.Intn(5) - 2},
			map[string]any{"TCPForward": "unix:/run/a.sock", "TerminateTLS": "a.test"}}[r.Intn(5)]
	}
	tcp := map[string]any{}
	for range r.Intn(5) {
		tcp[fmt.Sprint(r.Intn(65536))] = value()
	}
	handler := map[string]any{
		"Path":          "",
		"Proxy":         "http://localhost:3000/",
		"Text":          "<a>&\u2028\x00",
		"Redirect":      "302:https://${HOST}/",
		"AcceptAppCaps": []any{"cap:a", nil, "cap:b"},
	}
	for _, k := range []string{"Path", "Proxy", "Text", "Redirect", "AcceptAppCaps"} {
		if oneIn(r, 2) {
			delete(handler, k)
		}
	}
	web := map[string]any{
		"z.test:443": map[string]any{"Handlers": map[string]any{"/z": nil, "/": handler}},
		"a.test:80":  []any{nil, map[string]any{}, map[string]any{"Handlers": map[string]any{}}}[r.Intn(3)],
	}
	sc := map[string]any{
		"TCP":         tcp,
		"Web":         web,
		"Services":    map[string]any{"svc:z": map[string]any{"Tun": true}, "svc:a": map[string]any{"TCP": tcp, "Web": web}},
		"AllowFunnel": map[string]any{"z:443": true, "a:80": false},
		"Foreground":  map[string]any{"s": map[string]any{"TCP": tcp}, "n": nil},
		"ETag":        "ignored",
		"unknown":     true,
	}
	for _, k := range []string{"TCP", "Web", "Services", "AllowFunnel", "Foreground"} {
		switch r.Intn(5) {
		case 0:
			delete(sc, k)
		case 1:
			sc[k] = nil
		case 2:
			sc[k] = map[string]any{}
		}
	}
	var input any = sc
	if oneIn(r, 12) {
		input = nil
	}
	if oneIn(r, 12) {
		sc["TCP"] = map[string]any{"99999": value()}
	}
	data, _ := json.MarshalIndent(input, "", " ")
	data = bytes.ReplaceAll(data, []byte(`"ProxyProtocol": 0`), []byte(`"ProxyProtocol": -0`))
	return encoded(data)
}

func referenceServe(f fields) fields {
	var sc ipn.ServeConfig
	if json.Unmarshal(unhex(f.get(fieldHex)), &sc) != nil {
		return fail("invalid")
	}
	data, err := json.Marshal(sc)
	if err != nil {
		return fail("invalid")
	}
	sum := sha256.Sum256(data)
	data = append(data, '\n')
	data = append(data, hex.EncodeToString(sum[:])...)
	return encoded(data)
}
