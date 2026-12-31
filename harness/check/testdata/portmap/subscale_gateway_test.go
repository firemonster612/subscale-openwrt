// Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause
// Fake NAT-PMP, PCP and UPnP gateway state around the upstream test IGD's sockets.
package portmapper

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var portmapTestOffset atomic.Int64

func portmapTestNow() time.Time {
	return time.Now().Add(time.Duration(portmapTestOffset.Load()) * time.Second)
}

var portmapTestPMP, portmapTestIPv6 atomic.Bool
var portmapTestExternal, portmapTestLease atomic.Uint32
var portmapTestMaps, portmapTestDeletes, portmapTestLastPort atomic.Int32
var portmapTestBadDelete atomic.Bool
var portmapTestPoison atomic.Bool
var portmapTestDropMaps atomic.Bool
var portmapTestPMPEpoch atomic.Uint32
var portmapTestDescription atomic.Value
var portmapTestPermanent atomic.Bool
var portmapTestGateway = "10.77.0.1"
var portmapTestCaptureMu sync.Mutex
var portmapTestCapture []string

func portmapTestRecord(s string) {
	portmapTestCaptureMu.Lock()
	defer portmapTestCaptureMu.Unlock()
	portmapTestCapture = append(portmapTestCapture, s)
}

type portmapTestConn struct {
	net.PacketConn
	pxp bool
}

// portmapTestListen opens the gateway's UPnP (1900) or NAT-PMP/PCP (5351) socket.
func portmapTestListen(port int) (net.PacketConn, error) {
	c, err := net.ListenPacket("udp4", fmt.Sprintf("%s:%d", portmapTestGateway, port))
	if err != nil {
		return nil, err
	}
	return &portmapTestConn{c, port == 5351}, nil
}
func (c *portmapTestConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, e := c.PacketConn.ReadFrom(b)
	if e != nil {
		return n, a, e
	}
	packet := append([]byte(nil), b[:n]...)
	portmapTestRecord("UDP " + hex.EncodeToString(packet))
	if c.pxp && len(packet) >= 2 && packet[0] == 0 && portmapTestPMP.Load() {
		response := []byte{0, packet[1] | 128, 0, 0, 0, 0, 0, 100}
		if epoch := portmapTestPMPEpoch.Load(); epoch != 0 {
			binary.BigEndian.PutUint32(response[4:], epoch)
		}
		switch {
		case len(packet) == 2 && packet[1] == 0:
			response = append(response, 203, 0, 113, byte(portmapTestExternal.Load()))
		case len(packet) == 12 && packet[1] == 1:
			response = append(response, packet[4:6]...)
			response = append(response, 0x10, 0x92, 0, 0, 0, 2)
			if lease := portmapTestLease.Load(); lease != 0 {
				binary.BigEndian.PutUint32(response[12:], lease)
			}
			if binary.BigEndian.Uint32(packet[8:]) == 0 {
				portmapTestDeletes.Add(1)
			} else {
				portmapTestMaps.Add(1)
				if portmapTestDropMaps.Load() {
					return n, a, e
				}
			}
		default:
			return n, a, e
		}
		if portmapTestPoison.Load() && len(response) == 16 {
			wrong := append([]byte(nil), response...)
			wrong[8] ^= 1
			c.PacketConn.WriteTo(wrong, a)
			c.PacketConn.WriteTo(response[:2], a)
			c.PacketConn.WriteTo(make([]byte, 2049), a)
		}
		c.PacketConn.WriteTo(response, a)
	}
	return n, a, e
}
func (c *portmapTestConn) WriteTo(b []byte, a net.Addr) (int, error) {
	packet := append([]byte(nil), b...)
	if c.pxp && len(packet) == 60 && packet[0] == 2 {
		binary.BigEndian.PutUint32(packet[4:], 2)
		copy(packet[44:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 203, 0, 113, byte(portmapTestExternal.Load())})
		if portmapTestIPv6.Load() {
			ip := netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", portmapTestExternal.Load())).As16()
			copy(packet[44:], ip[:])
		}
	}
	if portmapTestPoison.Load() && c.pxp && len(packet) == 60 {
		wrong := append([]byte(nil), packet...)
		wrong[24] ^= 1
		c.PacketConn.WriteTo(wrong, a)
		c.PacketConn.WriteTo(packet[:23], a)
		c.PacketConn.WriteTo(make([]byte, 2049), a)
	}
	return c.PacketConn.WriteTo(packet, a)
}

// The upstream PCP server supplies its own MAP reply. Count requests here.
func portmapTestCountPCP(capture []string) (maps, deletes int) {
	for _, s := range capture {
		if !strings.HasPrefix(s, "UDP ") {
			continue
		}
		b, _ := hex.DecodeString(s[4:])
		if len(b) == 60 && b[0] == 2 && b[1] == 1 {
			if binary.BigEndian.Uint32(b[4:]) == 0 {
				deletes++
			} else {
				maps++
			}
		}
	}
	return
}
func portmapTestSOAP(action, inner string) string {
	return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>` +
		"<u:" + action + `Response xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">` + inner +
		"</u:" + action + "Response></s:Body></s:Envelope>"
}
func portmapTestHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	if r.URL.Path == "/rootDesc.xml" {
		fmt.Fprint(w, portmapTestDescription.Load().(string))
		return
	}
	action := strings.Trim(r.Header.Get("SOAPAction"), "\"")
	_, action, _ = strings.Cut(action, "#")
	portmapTestRecord("SOAP " + r.Header.Get("User-Agent") + " " + r.Header.Get("Content-Type") + " " + r.Header.Get("SOAPAction") + " " + string(body))
	switch action {
	case "GetExternalIPAddress":
		fmt.Fprint(w, portmapTestSOAP(action, fmt.Sprintf("<NewExternalIPAddress>203.0.113.%d</NewExternalIPAddress>", portmapTestExternal.Load())))
	case "GetStatusInfo":
		fmt.Fprint(w, portmapTestSOAP(action, "<NewConnectionStatus>Connected</NewConnectionStatus>"+
			"<NewLastConnectionError>ERROR_NONE</NewLastConnectionError><NewUptime>100</NewUptime>"))
	case "AddPortMapping", "AddAnyPortMapping":
		if portmapTestPermanent.Load() && !bytes.Contains(body, []byte("<NewLeaseDuration>0</NewLeaseDuration>")) {
			fmt.Fprint(w, testAddPortMappingPermanentLease)
			return
		}
		port := portmapTestRequestPort(body)
		if action == "AddAnyPortMapping" {
			port = 4242
		}
		portmapTestLastPort.Store(int32(port))
		portmapTestMaps.Add(1)
		inner := ""
		if action == "AddAnyPortMapping" {
			inner = "<NewReservedPort>4242</NewReservedPort>"
		}
		// Echo the actual action namespace, including legacy WANPPP services.
		response := portmapTestSOAP(action, inner)
		namespace := strings.Trim(r.Header.Get("SOAPAction"), "\"")
		namespace, _, _ = strings.Cut(namespace, "#")
		response = strings.ReplaceAll(response, "urn:schemas-upnp-org:service:WANIPConnection:1", namespace)
		fmt.Fprint(w, response)
	case "DeletePortMapping":
		if int32(portmapTestRequestPort(body)) != portmapTestLastPort.Load() {
			portmapTestBadDelete.Store(true)
		}
		portmapTestDeletes.Add(1)
		fmt.Fprint(w, portmapTestSOAP(action, ""))
	default:
		http.Error(w, "unknown SOAP action", 500)
	}
}
func portmapTestRequestPort(body []byte) int {
	decoder := xml.NewDecoder(bytes.NewReader(body))
	for {
		token, err := decoder.Token()
		if err != nil {
			return 0
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "NewExternalPort" {
			var value int
			decoder.DecodeElement(&value, &start)
			return value
		}
	}
}
