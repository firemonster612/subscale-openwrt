// UPnP reply oracles: the SSDP reply, IGD description and SOAP replies a LAN gateway sends
// the port mapper before any authentication, read by net/portmapper and the goupnp code it
// calls. Each op compares the decision the mapper takes from the reply, not goupnp's whole
// decoded value: parity covers what a real gateway sends, and on malformed input ours must
// only fail closed.

package oracle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	_ "unsafe" // Test-only access to unexported pinned reference functions.

	"github.com/huin/goupnp"
	"github.com/huin/goupnp/dcps/internetgateway2"
	"tailscale.com/util/ctxkey"
)

// uPnPDiscoResponse mirrors net/portmapper's unexported type.
type uPnPDiscoResponse struct{ Location, Server, USN string }

//go:linkname pmParseSSDP tailscale.com/net/portmapper.parseUPnPDiscoResponse
func pmParseSSDP(body []byte) (uPnPDiscoResponse, error)

//go:linkname pmUPnPErrorCode tailscale.com/net/portmapper.getUPnPErrorCode
func pmUPnPErrorCode(err error) (int, bool)

// pmHTTPClientKey is the context key net/portmapper's goupnp transport takes its client from.
//
//go:linkname pmHTTPClientKey tailscale.com/net/portmapper.upnpHTTPClientKey
var pmHTTPClientKey ctxkey.Key[*http.Client]

// The service types selectBestService asks the description for, in its order.
var upnpServiceTypes = []string{
	internetgateway2.URN_WANIPConnection_2,
	internetgateway2.URN_WANIPConnection_1,
	internetgateway2.URN_WANPPPConnection_1,
	"urn:dslforum-org:service:WANPPPConnection:1",
	"urn:dslforum-org:service:WANIPConnection:1",
}

// SOAP op kinds: the reply to each action the mapper reads, and to an add on a service
// without AddAnyPortMapping, whose reply carries no port.
const (
	soapStatus byte = 1 + iota
	soapIP
	soapAddAny
	soapAdd
)

func init() {
	registerOp(oracleOp{
		name:        "portmap_ssdp",
		requestKeys: []fieldName{fieldHex},
		generate:    generateSSDPReply,
		reference:   referenceSSDP,
		accept:      acceptSSDP,
	})
	registerOp(oracleOp{
		name:        "portmap_igd_root",
		requestKeys: []fieldName{fieldHex, fieldURL},
		generate:    generateIGDRoot,
		reference:   referenceIGDRoot,
		accept:      acceptIGDRoot,
	})
	registerOp(oracleOp{
		name:        "portmap_igd_soap",
		requestKeys: []fieldName{fieldHex, fieldKind},
		generate:    generateSOAPReply,
		reference:   referenceSOAP,
		accept:      acceptSOAP,
	})
}

// appendText appends s with a two-byte length, as the C probe writes a string.
func appendText(out []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint16(out, uint16(len(s))), s...)
}

// Whether the probe loop counts the reply as UPnP; if so, whether its Location is a root
// getUPnPRootDevice fetches, then its Location, Server and USN.
func referenceSSDP(f fields) fields {
	b := unhex(f.get(fieldHex))
	if !bytes.Contains(b, []byte(":InternetGatewayDevice:")) {
		return encoded([]byte{0})
	}
	meta, err := pmParseSSDP(b)
	if err != nil {
		return encoded([]byte{0})
	}
	out := appendText([]byte{1, boolByte(upnpRoot(meta.Location))}, meta.Location)
	return encoded(appendText(appendText(out, meta.Server), meta.USN))
}

// upnpRoot reports whether getUPnPRootDevice fetches location: it parses, its host is an
// address with a port (netip.ParseAddrPort), and its scheme is http. goupnp's client fails
// any other scheme but https, and no IGD serves its description over TLS; ours takes http.
func upnpRoot(location string) bool {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "http" {
		return false
	}
	_, err = netip.ParseAddrPort(u.Host)
	return err == nil
}

// ssdpHead matches a well-formed response head: a status line, then header lines whose
// names are HTTP tokens, every line ending in CRLF.
var ssdpHead = regexp.MustCompile("^HTTP/1\\.[01] [0-9]{3}( [^\\x00-\\x1f\\x7f]*)?\\r\\n" +
	"([!#$%&'*+.^_`|~0-9A-Za-z-]+:[ \\t]*([^\\x00-\\x1f\\x7f]*[^ \\t\\x00-\\x1f\\x7f])?[ \\t]*\\r\\n)*\\r\\n")

// acceptSSDP allows ours to drop a reply whose head is malformed (ssdpHead), or that repeats
// Location, USN or Server or carries one longer than its meta field. UDA sends each header
// once and real values are a fraction of those bounds, so such a reply is malformed, and
// ours (with the shared HTTP/1 parser) fails closed on it where Go's reader is lenient.
//
// It also allows ours to skip a root whose Location is not an RFC 3986 reference
// (uriReference), which Go's url.Parse reads leniently.
func acceptSSDP(input, want, got fields) fields {
	b := unhex(input.get(fieldHex))
	if wantHex, gotHex := want.get(fieldHex), got.get(fieldHex); strings.HasPrefix(wantHex, "0101") &&
		gotHex == "0100"+wantHex[4:] {
		meta, _ := pmParseSSDP(b)
		if !uriReference(meta.Location) {
			return want
		}
	}
	if got.get(fieldHex) != "00" {
		return got
	}
	if !ssdpHead.Match(b) {
		return want
	}
	header, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return got
	}
	for name, limit := range map[string]int{"Location": 384, "Usn": 256, "Server": 128} {
		values := header.Header.Values(name)
		if len(values) > 1 || (len(values) == 1 && len(values[0]) >= limit) {
			return want
		}
	}
	return got
}

// fixedReply answers every request with a 200 carrying body.
type fixedReply []byte

func (b fixedReply) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode:    200,
		Status:        "200 OK",
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/xml"}},
		Body:          io.NopCloser(bytes.NewReader(b)),
		ContentLength: int64(len(b)),
		Request:       req,
	}, nil
}

// The wire target of a SOAP endpoint, or "" for one the mapper cannot post to.
func upnpEndpoint(u url.URL) string {
	if u.Scheme != "http" || u.Host == "" {
		return ""
	}
	return "http://" + u.Host + u.RequestURI()
}

// igdServices fetches the description through goupnp as getUPnPRootDevice does, and lists
// the service clients selectBestService builds from it, in its order.
func igdServices(f fields) (*goupnp.RootDevice, []goupnp.ServiceClient, error) {
	loc, err := url.Parse(string(unhex(f.get(fieldURL))))
	if err != nil {
		panic(err) // The generator draws well-formed locations.
	}
	ctx := pmHTTPClientKey.WithValue(context.Background(), &http.Client{Transport: fixedReply(unhex(f.get(fieldHex)))})
	root, err := goupnp.DeviceByURLCtx(ctx, loc)
	if err != nil {
		return nil, nil, err
	}
	var services []goupnp.ServiceClient
	for _, urn := range upnpServiceTypes {
		clients, _ := goupnp.NewServiceClientsFromRootDevice(root, loc, urn)
		services = append(services, clients...)
	}
	return root, services, nil
}

// Whether the description yields a service selectBestService can use; if so, the root
// device's friendly name and manufacturer (which it logs), then each service in its order
// with the endpoint its SOAP requests go to.
func referenceIGDRoot(f fields) fields {
	root, services, err := igdServices(f)
	if err != nil || len(services) == 0 {
		return encoded([]byte{0})
	}
	out := appendText(appendText([]byte{1}, root.Device.FriendlyName), root.Device.Manufacturer)
	out = append(out, byte(len(services)))
	for _, c := range services {
		out = appendText(appendText(out, c.Service.ServiceType), upnpEndpoint(c.SOAPClient.EndpointURL))
	}
	return encoded(out)
}

// acceptUPnPXML allows ours to reject a document that is not well-formed XML (xmlEvents):
// ours fails closed on it, where goupnp may read past the damage.
func acceptUPnPXML(input, want, got fields) fields {
	if got.get(fieldHex) == "00" && !xmlWellFormed(unhex(input.get(fieldHex))) {
		return want
	}
	return got
}

// acceptIGDRoot is acceptUPnPXML, and also allows ours to reject a description with a
// WAN service goupnp cannot post to, whose endpoint host or URLBase host is not an IP
// address (ours carries numeric URLs only, resolving no names; IGDs write their own
// address), or whose
// controlURL is not an RFC 3986 reference (it holds whitespace, a control, `"<>\` or a
// broken escape, which goupnp escapes into a path no IGD serves). Ours drops such a
// device, where Go skips the service when its SOAP request fails.
//
// It allows ours to reject a description with more WAN services than ours keeps. And it
// allows ours to read a description whose specVersion or icon sizes goupnp fails to
// read as integers: real IGDs write them as numbers, and the mapper reads neither.
func acceptIGDRoot(input, want, got fields) fields {
	root, services, err := igdServices(input)
	var wrapped goupnp.ContextError
	var number *strconv.NumError
	if want.get(fieldHex) == "00" && errors.As(err, &wrapped) && errors.As(wrapped.Err, &number) {
		return want
	}
	if got.get(fieldHex) != "00" {
		return got
	}
	if len(services) > 8 { // PORTMAP_SERVICES, past what any IGD lists
		return want
	}
	if err == nil {
		if !numericHost(root.URLBase) {
			return want
		}
		for _, c := range services {
			if upnpEndpoint(c.SOAPClient.EndpointURL) == "" || !numericHost(c.SOAPClient.EndpointURL) || !uriReference(c.Service.ControlURL.Str) {
				return want
			}
		}
	}
	return acceptUPnPXML(input, want, got)
}

func numericHost(u url.URL) bool {
	_, err := netip.ParseAddr(u.Hostname())
	return err == nil
}

// uriReference reports whether s is a URI reference as ours reads one.
func uriReference(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"<>\`, c) >= 0 {
			return false
		}
		if c == '%' && (i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2])) {
			return false
		}
	}
	return true
}

func isHex(c byte) bool { return strings.IndexByte("0123456789abcdefABCDEF", c) >= 0 }

// A field value that sometimes carries the whitespace a pretty-printer leaves around it.
func padded(r *rand.Rand, s string) string {
	if oneIn(r, 12) {
		return []string{" ", "\n  ", "\t"}[r.Intn(3)] + s + []string{" ", "\n", ""}[r.Intn(3)]
	}
	return s
}

// joinElements joins sibling markup with nothing or with a pretty-printer's line breaks.
func joinElements(r *rand.Rand, parts ...string) string {
	return strings.Join(parts, pick(r, "", "", "\n", "\r\n  "))
}
