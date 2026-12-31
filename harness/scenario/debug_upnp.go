// Supply an IGD root and SOAP service for independent UPnP diagnostics.

package scenario

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

func debugUPnPFixture(t *topology) error {
	listener, err := net.Listen("tcp4", bridgeIP+":0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		if r.Method == "GET" {
			const deviceDescription = `<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType><friendlyName>Debug gateway</friendlyName><manufacturer>Subscale</manufacturer><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><controlURL>/control</controlURL></service></serviceList></device></root>`
			fmt.Fprint(w, deviceDescription)
			return
		}
		action := r.Header.Get("SOAPAction")
		_, action, _ = strings.Cut(action, "#")
		action = strings.TrimSuffix(action, `"`)
		value := ""
		switch action {
		case "GetExternalIPAddress":
			value = "<NewExternalIPAddress>203.0.113.1</NewExternalIPAddress>"
		case "AddAnyPortMapping":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "<NewInternalClient>10.99.0.11</NewInternalClient>") &&
				!strings.Contains(string(body), "<NewLeaseDuration>0</NewLeaseDuration>") {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">`+
					`<s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>`+
					`<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>725</errorCode>`+
					`<errorDescription>OnlyPermanentLeasesSupported</errorDescription>`+
					`</UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
				return
			}
			value = "<NewReservedPort>40000</NewReservedPort>"
		}
		const soapResponse = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:%sResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2">%s</u:%sResponse></s:Body></s:Envelope>`
		fmt.Fprintf(w, soapResponse, action, value, action)
	})}
	go func() { _ = server.Serve(listener) }()
	t.cleanup = append(t.cleanup, func() { _ = server.Close() })
	discovery, err := net.ListenPacket("udp4", bridgeIP+":1900")
	if err != nil {
		return err
	}
	t.cleanup = append(t.cleanup, func() { _ = discovery.Close() })
	go func() {
		seen := make(map[string]bool)
		var buf [2048]byte
		for {
			_, from, err := discovery.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if seen[from.String()] {
				continue
			}
			seen[from.String()] = true
			const discoveryResponse = "HTTP/1.1 200 OK\r\nLOCATION: http://%s/root.xml\r\nSERVER: Debug/1 UPnP/1.1\r\nUSN: uuid:debug::urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\r\n"
			reply := fmt.Sprintf(discoveryResponse, listener.Addr())
			_, _ = discovery.WriteTo([]byte(reply), from)
		}
	}()
	return nil
}
