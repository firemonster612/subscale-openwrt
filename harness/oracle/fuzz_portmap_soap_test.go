package oracle

import (
	"encoding/hex"
	"testing"
)

// A status reply whose Envelope is outside the SOAP namespace: goupnp fails it, and ours may
// read it only as goupnp reads it with the namespace put right.
func TestAcceptSOAPForeignNamespace(t *testing.T) {
	for _, c := range []struct {
		status string
		ours   byte
		accept bool
	}{
		{"Connected", 1, true},
		{"Disconnected", 1, false},
		{"Disconnected", 0, true},
	} {
		doc := `<s:Envelope xmlns:s="urn:not-soap"><s:Body>` +
			`<u:GetStatusInfoResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">` +
			`<NewConnectionStatus>` + c.status + `</NewConnectionStatus><NewUptime>1</NewUptime>` +
			`</u:GetStatusInfoResponse></s:Body></s:Envelope>`
		input := fields{values: fieldValues{
			fieldHex:  hex.EncodeToString([]byte(doc)),
			fieldKind: hex.EncodeToString([]byte{soapStatus}),
		}}
		want := referenceSOAP(input)
		if want.get(fieldHex) != "00" {
			t.Fatalf("%s: goupnp read a foreign-namespace reply as %s", c.status, want.get(fieldHex))
		}
		got := acceptSOAP(input, want, encoded([]byte{c.ours}))
		if accepted := got.get(fieldHex) == want.get(fieldHex); accepted != c.accept {
			t.Errorf("%s, ours %d: accepted %v, want %v", c.status, c.ours, accepted, c.accept)
		}
	}
}
