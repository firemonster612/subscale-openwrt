// Generators for the UPnP reply oracles: replies shaped like miniupnpd's and other IGDs',
// varied the ways real gateways vary them, and sometimes damaged.

package oracle

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
)

// mutateMarkup damages text the way a broken gateway or a lossy hop would: markup and
// separator bytes inserted, dropped or swapped, or a codec-style flip, cut or tail.
func mutateMarkup(r *rand.Rand, b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	const significant = "<>/&;=\"' :\r\n\t?!-[]#%x0"
	for edits := 1 + r.Intn(3); edits > 0 && len(b) > 0; edits-- {
		i := r.Intn(len(b))
		switch r.Intn(4) {
		case 0:
			b = append(b[:i], append([]byte{significant[r.Intn(len(significant))]}, b[i:]...)...)
		case 1:
			b = append(b[:i], b[i+1:]...)
		case 2:
			b[i] = significant[r.Intn(len(significant))]
		default:
			b = mutateCodec(r, b)
		}
	}
	return b
}

func generateSSDPReply(r *rand.Rand) fields {
	st := pick(r, "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2", "upnp:rootdevice",
		"urn:schemas-upnp-org:service:WANIPConnection:1", "uuid:0b8f2f2a-1dd2-11b2-a1c3-001b2f000001")
	usn := "uuid:0b8f2f2a-1dd2-11b2-a1c3-001b2f000001"
	if !strings.HasPrefix(st, "uuid:") {
		usn += "::" + st
	}
	location := pick(r, "http://192.168.1.1:5000/rootDesc.xml", "http://10.0.0.1:1900/igd.xml",
		"http://192.168.0.1:49152/description.xml", "http://192.168.1.1/rootDesc.xml",
		"http://router.lan:5000/rootDesc.xml", "http://[fe80::1]:5000/rootDesc.xml",
		"http://[fe80::1]/rootDesc.xml", "http://192.168.1.1:/rootDesc.xml", "ftp://192.168.1.1:21/rootDesc.xml")
	server := pick(r, "OpenWRT/OpenWrt UPnP/1.1 MiniUPnPd/2.3.3", "Linux/3.14 UPnP/1.0 Portable SDK for UPnP devices/1.6.19",
		"Linux, UPnP/1.0, Portable SDK for UPnP devices/1.14.0", "FRITZ!Box 7590 UPnP/1.0 AVM FRITZ!Box 7590 154.07.57")
	headers := []string{
		"CACHE-CONTROL: max-age=120", "ST: " + st, "USN: " + usn, "EXT:", "SERVER: " + server,
		"LOCATION: " + location, `OPT: "http://schemas.upnp.org/upnp/1/0/"; ns=01`,
		"01-NLS: 1", "BOOTID.UPNP.ORG: 1", "CONFIGID.UPNP.ORG: 1337",
	}
	r.Shuffle(len(headers), func(i, j int) { headers[i], headers[j] = headers[j], headers[i] })
	headers = headers[:4+r.Intn(len(headers)-3)]
	for i, h := range headers {
		name, value, _ := strings.Cut(h, ":")
		switch r.Intn(4) {
		case 0:
			name = strings.ToLower(name)
		case 1:
			name = strings.ToUpper(name[:1]) + strings.ToLower(name[1:])
		}
		headers[i] = name + ":" + pick(r, value, value, strings.TrimSpace(value), value+" ")
	}
	if oneIn(r, 6) {
		headers = append(headers, "Content-Length: 0")
	}
	eol := pick(r, "\r\n", "\r\n", "\r\n", "\n")
	status := pick(r, "HTTP/1.1 200 OK", "HTTP/1.1 200 OK", "HTTP/1.0 200 OK", "HTTP/1.1 404 Not Found", "HTTP/1.1 200")
	b := []byte(status + eol + strings.Join(headers, eol) + eol + eol)
	if oneIn(r, 3) {
		b = mutateMarkup(r, b)
	}
	return encoded(b)
}

// A WAN connection service, or another service an IGD lists beside them. No controlURL is
// empty: UPnP requires one, goupnp resolves an empty one to the base URL's root, and ours
// drops the device (test/portmap/unit_portmap_xml.c pins that).
func upnpService(r *rand.Rand) string {
	kind := pick(r, upnpServiceTypes[0], upnpServiceTypes[1], upnpServiceTypes[1], upnpServiceTypes[2],
		upnpServiceTypes[3], upnpServiceTypes[4], "urn:schemas-upnp-org:service:Layer3Forwarding:1",
		"urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1")
	control := pick(r, "/ctl/IPConn", "ctl/IPConn", "/upnp/control/WANIPConn1", "./ctl/x", "../ctl/IPConn",
		"/ctl/a/../IPConn", "http://192.168.1.1:5000/ctl/IPConn", "/ctl?service=1", "/ctl#frag", "/ctl/%41")
	parts := []string{
		"<serviceType>" + padded(r, kind) + "</serviceType>",
		"<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>",
		"<SCPDURL>/WANIPCn.xml</SCPDURL>",
		"<controlURL>" + padded(r, control) + "</controlURL>",
		"<eventSubURL>/evt/IPConn</eventSubURL>",
	}
	if oneIn(r, 4) {
		r.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	}
	return "<service>" + joinElements(r, parts...) + "</service>"
}

// A device with its services, and below the root an InternetGatewayDevice's WAN devices.
func upnpDevice(r *rand.Rand, depth int) string {
	types := []string{"InternetGatewayDevice:1", "WANDevice:1", "WANConnectionDevice:1"}
	name := pick(r, "OpenWrt router", "FRITZ!Box 7590", "R&amp;D gateway", "Routeur été", "<![CDATA[A<B]]>", "")
	parts := []string{
		"<deviceType>urn:schemas-upnp-org:device:" + types[min(depth, 2)] + "</deviceType>",
		"<friendlyName>" + padded(r, name) + "</friendlyName>",
		"<manufacturer>" + padded(r, pick(r, "OpenWrt", "AVM Berlin", "Tom &amp; Jerry", "&#x41;&#66;C")) + "</manufacturer>",
		"<modelName>" + pick(r, "OpenWrt", "<!-- x -->FRITZ!Box") + "</modelName>",
		"<UDN>uuid:0b8f2f2a-1dd2-11b2-a1c3-00000000000" + fmt.Sprint(depth) + "</UDN>",
	}
	var services []string
	for n := r.Intn(4); n > 0; n-- {
		services = append(services, upnpService(r))
	}
	if len(services) > 0 {
		parts = append(parts, "<serviceList>"+joinElements(r, services...)+"</serviceList>")
	}
	if depth < 2 && !oneIn(r, 5) {
		children := []string{upnpDevice(r, depth+1)}
		if oneIn(r, 6) {
			children = append(children, upnpDevice(r, depth+1))
		}
		// After the serviceList, as UDA's device schema orders them: there Go's visit order
		// (a device's services, then its children's) is document order, which ours keeps.
		parts = append(parts, "<deviceList>"+joinElements(r, children...)+"</deviceList>")
	}
	if depth == 0 {
		parts = append(parts, "<presentationURL>http://192.168.1.1/</presentationURL>")
	}
	return "<device>" + joinElements(r, parts...) + "</device>"
}

func generateIGDRoot(r *rand.Rand) fields {
	location := pick(r, "http://192.168.1.1:5000/rootDesc.xml", "http://10.0.0.1:49152/a/b/desc.xml?x=1",
		"http://192.168.0.1:1900/igd.xml")
	parts := []string{"<specVersion><major>1</major><minor>" + pick(r, "0", "1") + "</minor></specVersion>"}
	if oneIn(r, 4) {
		parts = append(parts, "<URLBase>"+pick(r, "http://192.168.1.1:5000", "http://192.168.1.1:5000/", "http://10.0.0.2:80/base/", "")+"</URLBase>")
	}
	parts = append(parts, upnpDevice(r, 0))
	open := pick(r, `<root xmlns="urn:schemas-upnp-org:device-1-0">`, `<root xmlns="urn:schemas-upnp-org:device-1-0" configId="1337">`,
		`<d:root xmlns:d="urn:schemas-upnp-org:device-1-0">`)
	closing := "</root>"
	if strings.HasPrefix(open, "<d:") {
		closing = "</d:root>"
	}
	doc := pick(r, `<?xml version="1.0"?>`, `<?xml version="1.0" encoding="utf-8"?>`, "", "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"UTF-8\"?>") +
		pick(r, "", "\n", "\r\n") + open + joinElements(r, parts...) + closing + pick(r, "", "", "\n", "\r\n")
	b := []byte(doc)
	if oneIn(r, 3) {
		b = mutateMarkup(r, b)
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(b), fieldURL: hex.EncodeToString([]byte(location))}}
}

// The SOAP reply for one op kind: the action's response with its out arguments, or a fault.
func generateSOAPReply(r *rand.Rand) fields {
	kind := byte(1 + r.Intn(4))
	name := map[byte]string{soapStatus: "GetStatusInfo", soapIP: "GetExternalIPAddress", soapAddAny: "AddAnyPortMapping", soapAdd: "AddPortMapping"}[kind]
	var args []string
	switch kind {
	case soapStatus:
		args = []string{
			"<NewConnectionStatus>" + padded(r, pick(r, "Connected", "Connected", "Up", "Disconnected", "Connecting", "")) + "</NewConnectionStatus>",
			"<NewLastConnectionError>" + pick(r, "ERROR_NONE", "") + "</NewLastConnectionError>",
			"<NewUptime>" + padded(r, pick(r, "86400", "0", "4294967295", "")) + "</NewUptime>",
		}
	case soapIP:
		args = []string{"<NewExternalIPAddress>" + padded(r, pick(r, "203.0.113.7", "192.168.100.2", "0.0.0.0",
			"", "2001:db8::1", "::ffff:203.0.113.7", "203.0.113.07", "fe80::1%eth0", "1.2.3")) + "</NewExternalIPAddress>"}
	case soapAddAny:
		args = []string{"<NewReservedPort>" + padded(r, pick(r, "41641", "1024", "65535", "65536", "0", "", "+5", "0041641")) + "</NewReservedPort>"}
	}
	if oneIn(r, 4) {
		r.Shuffle(len(args), func(i, j int) { args[i], args[j] = args[j], args[i] })
	}
	prefix := pick(r, "s", "s", "SOAP-ENV", "soap")
	service := pick(r, "urn:schemas-upnp-org:service:WANIPConnection:1", "urn:schemas-upnp-org:service:WANIPConnection:2")
	body := "<u:" + name + "Response xmlns:u=\"" + service + "\">" + joinElements(r, args...) + "</u:" + name + "Response>"
	if oneIn(r, 4) {
		code := pick(r, "402", "725", "718", "501", "", "x")
		detail := "<UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>" + code +
			"</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError>"
		if oneIn(r, 3) { // misplaced codes, which getUPnPErrorCode does not read
			detail = pick(r, "<Other><errorCode>"+code+"</errorCode></Other>", "<x/>"+detail,
				"<UPnPError><x><errorCode>"+code+"</errorCode></x></UPnPError>")
		}
		detail = "<detail>" + detail + "</detail>"
		if oneIn(r, 8) {
			detail = "<errorCode>" + code + "</errorCode>"
		}
		body = "<" + prefix + ":Fault><faultcode>" + prefix + ":Client</faultcode><faultstring>UPnPError</faultstring>" +
			detail + "</" + prefix + ":Fault>"
	}
	doc := pick(r, `<?xml version="1.0"?>`, `<?xml version="1.0" encoding="utf-8"?>`, "") + pick(r, "", "\n") +
		"<" + prefix + ":Envelope xmlns:" + prefix + "=\"http://schemas.xmlsoap.org/soap/envelope/\" " + prefix +
		":encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" +
		joinElements(r, "<"+prefix+":Body>"+joinElements(r, body)+"</"+prefix+":Body>") + "</" + prefix + ":Envelope>" + pick(r, "", "\r\n")
	b := []byte(doc)
	if oneIn(r, 3) {
		b = mutateMarkup(r, b)
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(b), fieldKind: hex.EncodeToString([]byte{kind})}}
}
