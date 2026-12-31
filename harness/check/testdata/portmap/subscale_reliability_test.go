// Exercise the C mapper's discovery and lease lifecycle against the fake gateway.
package portmapper

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func portmapTestStandalone(t *testing.T) {
	t.Run("standalone-netcheck", func(t *testing.T) {
		for _, mode := range []struct {
			name, result string
			options      TestIGDOptions
		}{
			{"pmp", "PROBE 0 0 1 0", TestIGDOptions{PMP: true}},
			{"upnp", "PROBE 0 1 0 0", TestIGDOptions{UPnP: true}},
		} {
			t.Run(mode.name, func(t *testing.T) {
				portmapTestMaps.Store(0)
				portmapTestExternal.Store(1)
				portmapTestDescription.Store(pfSenseRootDescXML)
				d, err := NewTestIGD(t, mode.options)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close()
				d.SetUPnPHandler(http.HandlerFunc(portmapTestHTTP))
				cmd := portmapTestInClient(portmapTestBinary(), "-netcheck")
				out, err := cmd.CombinedOutput()
				if err != nil || strings.TrimSpace(string(out)) != mode.result {
					t.Fatalf("netcheck: %v %s, want %s", err, out, mode.result)
				}
				if n := portmapTestMaps.Load(); n != 0 {
					t.Fatalf("standalone netcheck sent %d mapping requests", n)
				}
			})
		}
	})
}

func portmapTestProbeLease(t *testing.T) {
	t.Run("probe-keeps-renewal-deadline", func(t *testing.T) {
		portmapTestExternal.Store(1)
		portmapTestLease.Store(120)
		defer portmapTestLease.Store(0)
		d, err := NewTestIGD(t, TestIGDOptions{PMP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		w := portmapTestStart(t, false)
		w.line(t, "MAP 203.0.113.1 ")
		fmt.Fprintln(w.input, "t 30\np")
		w.line(t, "PROBE 0 0 1 0")
		select {
		case line := <-w.lines:
			t.Fatalf("probe interrupted the active lease: %q", line)
		case <-time.After(500 * time.Millisecond):
		}
		fmt.Fprintln(w.input, "t 31")
		w.line(t, "MAP 203.0.113.1 ")
		w.stop(t)
	})
}

func portmapTestPublicGateway(t *testing.T) {
	t.Run("public-gateway-is-skipped", func(t *testing.T) {
		ns := portmapEnv.ns
		portmapTestIP(t, "addr", "add", "198.51.100.1/24", "dev", "pmg0")
		defer portmapTestIP(t, "addr", "del", "198.51.100.1/24", "dev", "pmg0")
		portmapTestIP(t, "-n", ns, "addr", "add", "198.51.100.2/24", "dev", "pmc0")
		defer portmapTestIP(t, "-n", ns, "addr", "del", "198.51.100.2/24", "dev", "pmc0")
		portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "198.51.100.1", "dev", "pmc0", "src", "198.51.100.2")
		defer portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.2")
		portmapTestGateway = "198.51.100.1"
		defer func() { portmapTestGateway = "10.77.0.1" }()
		d, err := NewTestIGD(t, TestIGDOptions{PMP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		w := portmapTestStart(t, false, "-probe")
		line := w.line(t, "")
		if strings.HasPrefix(line, "STATE ") {
			line = w.line(t, "")
		}
		if line != "ERROR 101" {
			t.Fatalf("expected no eligible gateway, got %q", line)
		}
		w.stop(t)
	})
}

func portmapTestSOAPDeadline(t *testing.T) {
	t.Run("soap-uses-attempt-deadline", func(t *testing.T) {
		portmapTestExternal.Store(1)
		portmapTestDescription.Store(pfSenseRootDescXML)
		d, err := NewTestIGD(t, TestIGDOptions{UPnP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		d.SetUPnPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			action := r.Header.Get("SOAPAction")
			if strings.Contains(action, "#GetExternalIPAddress") || strings.Contains(action, "#AddPortMapping") {
				// Hold the SOAP response past the mapper's real-time attempt deadline.
				time.Sleep(1200 * time.Millisecond)
			}
			portmapTestHTTP(w, r)
		}))
		w := portmapTestStart(t, false)
		w.line(t, "MAP 203.0.113.1 ")
		w.stop(t)
	})
}

func portmapTestLeaseWithdrawal(t *testing.T) {
	t.Run("lease-expires-during-renewal", func(t *testing.T) {
		portmapTestExternal.Store(1)
		portmapTestLease.Store(4)
		defer portmapTestLease.Store(0)
		portmapTestDescription.Store(pfSenseRootDescXML)
		d, err := NewTestIGD(t, TestIGDOptions{PMP: true, UPnP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		renewal, release := make(chan struct{}, 1), make(chan struct{})
		defer close(release)
		d.SetUPnPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.Header.Get("SOAPAction"), "#GetExternalIPAddress") {
				select {
				case renewal <- struct{}{}:
				default:
				}
				<-release
			}
			portmapTestHTTP(w, r)
		}))
		w := portmapTestStart(t, false, "-magic")
		w.line(t, "MAGIC 203.0.113.1 ")
		portmapTestDropMaps.Store(true)
		defer portmapTestDropMaps.Store(false)
		fmt.Fprintln(w.input, "t 2")
		select {
		case <-renewal:
		case <-time.After(4 * time.Second):
			t.Fatal("renewal did not reach SOAP")
		}
		fmt.Fprintln(w.input, "t 2")
		limit := time.After(time.Second)
		for {
			select {
			case line, ok := <-w.lines:
				if !ok {
					t.Fatal("worker stopped during renewal")
				}
				if strings.HasPrefix(line, "NETINFO ") && !strings.Contains(line, `"HavePortMap":true`) {
					w.stop(t)
					return
				}
			case <-limit:
				t.Fatal("expired mapping remained advertised during renewal")
			}
		}
	})
	t.Run("pmp-reboot-withdraws-lease", func(t *testing.T) {
		portmapTestExternal.Store(1)
		portmapTestLease.Store(1800)
		defer portmapTestLease.Store(0)
		d, err := NewTestIGD(t, TestIGDOptions{PMP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		w := portmapTestStart(t, false)
		w.line(t, "MAP 203.0.113.1 ")
		portmapTestPMPEpoch.Store(99)
		defer portmapTestPMPEpoch.Store(0)
		fmt.Fprintln(w.input, "t 601\np")
		if line := w.line(t, ""); line != "WITHDRAWN" {
			t.Fatalf("first event after reboot = %q, want withdrawal", line)
		}
		w.stop(t)
	})
}

func portmapTestInFlightRouteChange(t *testing.T) {
	t.Run("route-change-cancels-inflight-mapping", func(t *testing.T) {
		ns := portmapEnv.ns
		portmapTestIP(t, "-n", ns, "addr", "replace", "10.77.0.4/24", "dev", "pmc0")
		defer portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.2")
		portmapTestExternal.Store(1)
		portmapTestDescription.Store(pfSenseRootDescXML)
		portmapTestCaptureMu.Lock()
		portmapTestCapture = nil
		portmapTestCaptureMu.Unlock()
		d, err := NewTestIGD(t, TestIGDOptions{UPnP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		started, release := make(chan struct{}), make(chan struct{}, 1)
		defer close(release)
		var first atomic.Bool
		d.SetUPnPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rootDesc.xml" && !first.Swap(true) {
				close(started)
				<-release
			}
			portmapTestHTTP(w, r)
		}))
		w := portmapTestStart(t, false, "-magic")
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("root fetch did not start")
		}
		portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.4")
		fmt.Fprintln(w.input, "l")
		w.line(t, "BOUND 12345")
		release <- struct{}{}
		w.line(t, "MAGIC 203.0.113.1 ")
		portmapTestCaptureMu.Lock()
		capture := strings.Join(portmapTestCapture, "\n")
		portmapTestCaptureMu.Unlock()
		if !strings.Contains(capture, "<NewInternalClient>10.77.0.4</NewInternalClient>") ||
			strings.Contains(capture, "<NewInternalClient>10.77.0.2</NewInternalClient>") {
			t.Fatalf("mapping created with the old source after link change:\n%s", capture)
		}
		w.stop(t)
	})
}
