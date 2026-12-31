package oracle

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"

	"tailscale.com/ipn"
)

// prefs_json and masked_prefs_json unmarshal into ipn.NewPrefs() or an empty
// ipn.MaskedPrefs and compare the re-marshaled JSON exactly for well-formed
// documents: every field, null values, empty lists, duplicate keys, mask objects
// and the nested Config. Truncated documents only have to fail.
func init() {
	examples := textCases(
		"{}", "null", "{", "[]", `{"RouteAll":"true"}`,
		`{"NoStatefulFiltering":null,"CorpDNS":null,"Sync":null}`,
		`{"RelayServerStaticEndpoints":[],"RelayServerPort":0,"AdvertiseRoutes":[]}`,
		`{"RelayServerStaticEndpoints":["[2001:DB8::1]:0043","[fe80::a%lo]:53"]}`,
		`{"AutoUpdateSet":{"CheckSet":true,"CheckSet":false},"RouteAllSet":true,"RouteAllSet":false}`,
		`{"AutoUpdateSet":{"CheckSet":true},"AutoUpdateSet":{"ApplySet":true}}`,
		`{"ExitNodeIP":"::FFFF:192.0.2.1","AdvertiseRoutes":["2001:0DB8::a/64","192.0.2.3/24"]}`,
		`{"Config":{}}`, `{"Config":{"NodeID":"n-test","DisallowedTKAStateIDs":[]}}`,
		fmt.Sprintf(`{"Config":{"PrivateNodeKey":"privkey:%s","UserProfile":{"ID":7,"LoginName":"x"}}}`, strings.Repeat("AB", 32)),
		`{"DriveShares":[{"name":"docs","path":"/a&b","who":"fred"}]}`,
	)
	for _, masked := range []bool{false, true} {
		name := "prefs_json"
		if masked {
			name = "masked_prefs_json"
		}
		registerOp(oracleOp{
			name: name, requestKeys: []fieldName{fieldHex}, examples: examples,
			generate:  func(r *rand.Rand) fields { return randomPrefsJSON(r, masked) },
			reference: func(f fields) fields { return referencePrefs(f, masked) },
		})
	}
}

func randomPrefsJSON(r *rand.Rand, masked bool) fields {
	// Pick a different subset on each iteration so the defaults, omitted
	// fields and explicitly set values all take part in the round trip.
	values := []struct{ key, json string }{
		{"ControlURL", `"https://coord.example/path?q=foo&bar"`},
		{"RouteAll", "true"}, {"CorpDNS", "false"}, {"RunSSH", "true"},
		{"RunWebClient", "true"}, {"LoggedOut", "true"}, {"WantRunning", "true"},
		{"ExitNodeID", `"n123"`}, {"ExitNodeIP", `"2001:0db8::cafE"`},
		{"AutoExitNode", `"any"`}, {"InternalExitNodePrior", `"n456"`},
		{"ExitNodeAllowLANAccess", "true"}, {"ShieldsUp", "true"},
		{"Hostname", `"my-é-host\u2028"`}, {"NotepadURLs", "true"},
		{"ForceDaemon", "true"}, {"Egg", "true"}, {"Sync", "false"},
		{"AdvertiseTags", `["tag:a","tag:b"]`},
		{"AdvertiseServices", `["svc:example"]`},
		{"AdvertiseRoutes", `["fd7a:115C:a1e0::44/64","192.0.2.43/24"]`},
		{"NoSNAT", "true"}, {"NoStatefulFiltering", "false"},
		{"NetfilterMode", fmt.Sprint(r.Intn(3))}, {"OperatorUser", `"alice"`},
		{"ProfileName", `"my profile"`}, {"AutoUpdate", `{"Check":false,"Apply":true}`},
		{"AppConnector", `{"Advertise":true}`}, {"PostureChecking", "true"},
		{"NetfilterKind", `"nftables"`}, {"RemoteConfig", "true"},
		{"DriveShares", `[{"name":"docs","path":"/srv/docs"},{"name":"pics","path":"/srv/pics"}]`},
		{"RelayServerPort", fmt.Sprint(r.Intn(65536))},
		{"RelayServerStaticEndpoints", `["192.0.2.1:53","[2001:db8::1]:65535"]`},
	}
	obj := map[string]json.RawMessage{}
	for _, v := range values {
		if oneIn(r, 3) {
			obj[v.key] = json.RawMessage(v.json)
			if oneIn(r, 8) {
				obj[v.key] = json.RawMessage("null")
			}
		}
		if masked && oneIn(r, 4) {
			obj[v.key+"Set"] = json.RawMessage("true")
			if v.key == "AutoUpdate" {
				obj["AutoUpdateSet"] = json.RawMessage(`{"ApplySet":true,"CheckSet":false}`)
			}
		}
	}
	obj["UnrecognizedPreference"] = json.RawMessage(`{"future":[true,1,"text"]}`)
	if oneIn(r, 10) {
		const config = `{"PrivateNodeKey":"privkey:%s","NodeID":"n-test",` +
			`"UserProfile":{"ID":%d,"DisplayName":"Alice"}}`
		obj["Config"] = json.RawMessage(fmt.Sprintf(config, randomHex(r, 32), r.Int63()))
	}
	data, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	if oneIn(r, 10) {
		// Truncation here always leaves an incomplete JSON document. The C
		// parser has its own bounds and does not have to accept extensions.
		data = data[:r.Intn(len(data))]
	}
	return encoded(data)
}

func referencePrefs(f fields, masked bool) fields {
	data := unhex(f.get(fieldHex))
	var p any = ipn.NewPrefs()
	if masked {
		p = &ipn.MaskedPrefs{}
	}
	if err := json.Unmarshal(data, p); err != nil {
		return fail("invalid")
	}
	data, err := json.Marshal(p)
	if err != nil {
		return fail("invalid")
	}
	return encoded(data)
}
