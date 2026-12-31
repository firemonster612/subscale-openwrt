// The SOAP reply oracle: what the port mapper decides from a gateway's reply to one action,
// read by goupnp's generated WANIPConnection clients, and what ours may decide differently.

package oracle

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/huin/goupnp"
	"github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/huin/goupnp/soap"
)

// acceptSOAP allows what acceptSOAPRead does. A reply with its Envelope or Body outside the
// SOAP envelope namespace fails goupnp's reader, while ours matches local names only, as goupnp
// does for every other element. So ours must decide such a (malformed) reply as goupnp decides
// it with the namespace put right.
func acceptSOAP(input, want, got fields) fields {
	renamed, foreign := soapEnvelopeNamespaced(unhex(input.get(fieldHex)))
	if !foreign {
		return acceptSOAPRead(input, want, got)
	}
	fixed := fields{values: fieldValues{fieldHex: hex.EncodeToString(renamed), fieldKind: input.get(fieldKind)}}
	fixedWant := referenceSOAP(fixed)
	if acceptSOAPRead(fixed, fixedWant, got).get(fieldHex) == fixedWant.get(fieldHex) {
		return want
	}
	return got
}

// acceptSOAPRead is acceptUPnPXML, and also allows ours not to retry a fault whose errorCode is
// not written as the bare 402 or 725: Go reads the code as an integer (spaces, leading zeros
// and a sign allowed), while IGDs write the bare code and ours compares that text. It
// allows ours to fail an add whose NewReservedPort is 0, which reserves nothing (Go would
// record a mapping to port 0), and to reject an external address with a zone, which no
// gateway's WAN address has (Go would map to it).
func acceptSOAPRead(input, want, got fields) fields {
	doc := unhex(input.get(fieldHex))
	if want.get(fieldHex) == "010000" && got.get(fieldHex) == "00" {
		return want
	}
	var reply struct {
		IP string `xml:"Body>GetExternalIPAddressResponse>NewExternalIPAddress"`
	}
	if got.get(fieldHex) == "00" && xml.Unmarshal(doc, &reply) == nil {
		if ip, err := netip.ParseAddr(reply.IP); err == nil && ip.Zone() != "" {
			return want
		}
	}
	if want.get(fieldHex) == "02" && got.get(fieldHex) == "00" {
		var fault struct {
			Code string `xml:"Body>Fault>detail>UPnPError>errorCode"`
		}
		if xml.Unmarshal(doc, &fault) == nil && fault.Code != "402" && fault.Code != "725" {
			return want
		}
	}
	return acceptUPnPXML(input, want, got)
}

const soapEnvelopeSpace = "http://schemas.xmlsoap.org/soap/envelope/"

// soapEnvelopeNamespaced returns doc with the root element and its children renamed into the
// SOAP envelope namespace, and whether any of them was outside it. A doc the decoder cannot
// read through comes back unchanged.
func soapEnvelopeNamespaced(doc []byte) ([]byte, bool) {
	d := xml.NewDecoder(bytes.NewReader(doc))
	var out []byte
	copied, depth, foreign := 0, 0, false
	for {
		start := int(d.InputOffset())
		tok, err := d.Token()
		if err == io.EOF {
			return append(out, doc[copied:]...), foreign
		}
		if err != nil {
			return doc, false
		}
		var name xml.Name
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			name = t.Name
		case xml.EndElement:
			name = t.Name
			depth--
			if depth >= 2 || int(d.InputOffset()) == start { // a self-closing tag's end
				continue
			}
		default:
			continue
		}
		if depth > 2 {
			continue
		}
		foreign = foreign || name.Space != soapEnvelopeSpace
		out = append(out, doc[copied:start]...)
		out = append(out, soapRenamedTag(doc[start:d.InputOffset()], name.Local, depth == 1)...)
		copied = int(d.InputOffset())
	}
}

// soapRenamedTag rewrites the start or end tag's name as utsoap:local, declaring that prefix
// for the SOAP envelope namespace on the root's start tag.
func soapRenamedTag(tag []byte, local string, root bool) []byte {
	if bytes.HasPrefix(tag, []byte("</")) {
		return []byte("</utsoap:" + local + ">")
	}
	end := 1 + bytes.IndexAny(tag[1:], " \t\r\n/>")
	name := "<utsoap:" + local
	if root {
		name += ` xmlns:utsoap="` + soapEnvelopeSpace + `"`
	}
	return append([]byte(name), tag[end:]...)
}

// What the mapper decides from the reply to one action: for a status, whether the service
// is connected; for an address, whether it parses and its family and bytes; for an add,
// success (with the port AddAnyPortMapping returned) or a fault that retries the add as
// permanent (2), else failure.
func referenceSOAP(f fields) fields {
	sc := soap.NewSOAPClient(url.URL{Scheme: "http", Host: "10.0.0.1:5000", Path: "/ctl/IPConn"})
	sc.HTTPClient.Transport = fixedReply(unhex(f.get(fieldHex)))
	service := goupnp.ServiceClient{SOAPClient: sc}
	ip1 := internetgateway2.WANIPConnection1{ServiceClient: service}
	ip2 := internetgateway2.WANIPConnection2{ServiceClient: service}
	ctx := context.Background()
	switch unhex(f.get(fieldKind))[0] {
	case soapStatus:
		// The generated client fails a reply whose NewUptime is not a ui4, after reading the
		// status. Ours reads only the status: UPnP requires the uptime, so a reply without a
		// valid one is malformed, and the mapper takes nothing else from it.
		status, _, _, err := ip1.GetStatusInfoCtx(ctx)
		var uptime *strconv.NumError
		if errors.As(err, &uptime) {
			err = nil
		}
		connected := err == nil && (status == "Connected" || status == "Up")
		return encoded([]byte{boolByte(connected)})
	case soapIP:
		text, err := ip1.GetExternalIPAddressCtx(ctx)
		ip, perr := netip.ParseAddr(text)
		if err != nil || perr != nil {
			return encoded([]byte{0})
		}
		b := ip.As16()
		return encoded(append([]byte{1, boolByte(ip.Is4())}, b[:]...))
	case soapAddAny:
		port, err := ip2.AddAnyPortMappingCtx(ctx, "", 41641, "UDP", 41641, "10.0.0.2", true, "tailscale-portmap", 7200)
		if err == nil {
			return encoded(binary.BigEndian.AppendUint16([]byte{1}, port))
		}
		return encoded([]byte{addFault(err)})
	default:
		err := ip1.AddPortMappingCtx(ctx, "", 41641, "UDP", 41641, "10.0.0.2", true, "tailscale-portmap", 7200)
		if err == nil {
			return encoded([]byte{1})
		}
		return encoded([]byte{addFault(err)})
	}
}

// 2 when tryUPnPPortmapWithDevice retries a failed add as permanent, else 0.
func addFault(err error) byte {
	if code, ok := pmUPnPErrorCode(err); ok && (code == 402 || code == 725) {
		return 2
	}
	return 0
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}
