// Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause
// Compare the C mapper with Go's client against the fake gateway, per protocol mode.
package portmapper

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/util/eventbus"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

func TestSubscalePortmapReference(t *testing.T) {
	if !portmapEnv.worker {
		t.Skip("helper")
	}
	bus := eventbus.New()
	defer bus.Close()
	var client *Client
	var output sync.Mutex
	client = NewClient(Config{NetMon: netmon.NewStatic(), EventBus: bus, OnChange: func() {
		output.Lock()
		defer output.Unlock()
		client.mu.Lock()
		m := client.mapping
		client.mu.Unlock()
		if m == nil {
			return
		}
		fmt.Printf("MAP %s %d\n", m.External().Addr(), m.External().Port())
	}})
	client.SetGatewayLookupFunc(func() (netip.Addr, netip.Addr, bool) {
		return netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2"), true
	})
	client.testPxPPort = 5351
	client.testUPnPPort = 1900
	client.SetLocalPort(12345)
	ctx := context.Background()
	probe, err := client.Probe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("PROBE %t %t %t\n", probe.UPnP, probe.PMP, probe.PCP)
	client.GetCachedMappingOrStartCreatingOne()
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		line := input.Text()
		if line == "q" {
			client.Close()
			fmt.Println("STOPPED")
			return
		}
		if strings.HasPrefix(line, "t ") {
			delta, err := strconv.ParseInt(line[2:], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			portmapTestOffset.Add(delta)
			if delta >= 600 {
				if _, err := client.Probe(ctx); err != nil {
					t.Fatal(err)
				}
			}
			client.GetCachedMappingOrStartCreatingOne()
		}
	}
	client.Close()
}

func TestSubscalePortmap(t *testing.T) {
	if portmapEnv.ns == "" {
		t.Skip("harness only")
	}
	t.Run("trace-stop", func(t *testing.T) {
		d, err := NewTestIGD(t, TestIGDOptions{UPnP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		portmapTestDescription.Store(pfSenseRootDescXML)
		d.SetUPnPHandler(http.HandlerFunc(portmapTestHTTP))
		cmd := portmapTestInClient(portmapTestBinary(), "-trace-stop")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("trace stop: %v %s", err, out)
		}
	})
	portmapTestStandalone(t)
	portmapTestProbeLease(t)
	portmapTestPublicGateway(t)
	portmapTestSOAPDeadline(t)
	portmapTestLeaseWithdrawal(t)
	portmapTestInFlightRouteChange(t)
	t.Run("ssdp-prefers-higher-ranked-duplicate", func(t *testing.T) {
		if out, err := exec.Command(portmapTestBinary(), "-ssdp-order").CombinedOutput(); err != nil {
			t.Fatalf("SSDP order: %v %s", err, out)
		}
	})
	portmapTestXML(t)
	portmapTestDiscoveryCache(t)
	portmapTestRoutes(t)
	portmapTestMagic(t)
	checkPortmapModes(t)
}

type portmapMode struct {
	name      string
	options   TestIGDOptions
	desc      string
	permanent bool
}

func checkPortmapModes(t *testing.T) {
	t.Helper()
	for _, mode := range []portmapMode{
		{"upnp", TestIGDOptions{UPnP: true}, pfSenseRootDescXML, false},
		{"pmp", TestIGDOptions{PMP: true}, pfSenseRootDescXML, false},
		{"pcp", TestIGDOptions{PCP: true}, pfSenseRootDescXML, false},
		{"pcp-v6", TestIGDOptions{PCP: true}, pfSenseRootDescXML, false},
		{"all", TestIGDOptions{UPnP: true, PMP: true, PCP: true}, pfSenseRootDescXML, false},
		{"upnp-v2", TestIGDOptions{UPnP: true}, googleWifiRootDescXML, false},
		{"upnp-ppp", TestIGDOptions{UPnP: true}, strings.ReplaceAll(pfSenseRootDescXML, "WANIPConnection:1", "WANPPPConnection:1"), false},
		{"upnp-legacy", TestIGDOptions{UPnP: true}, huaweiRootDescXML, false},
		{"upnp-multiple", TestIGDOptions{UPnP: true}, mikrotikRootDescXML, false},
		{"upnp-permanent", TestIGDOptions{UPnP: true}, pfSenseRootDescXML, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			var expected []string
			for _, reference := range []bool{true, false} {
				portmapTestIPv6.Store(mode.name == "pcp-v6")
				firstIP, changedIP := "203.0.113.1", "203.0.113.2"
				if mode.name == "pcp-v6" {
					firstIP, changedIP = "2001:db8::1", "2001:db8::2"
				}
				portmapTestExternal.Store(1)
				portmapTestMaps.Store(0)
				portmapTestDeletes.Store(0)
				portmapTestBadDelete.Store(false)
				portmapTestDescription.Store(mode.desc)
				portmapTestPermanent.Store(mode.permanent)
				portmapTestPoison.Store(!reference)
				portmapTestCaptureMu.Lock()
				portmapTestCapture = nil
				portmapTestCaptureMu.Unlock()
				d, err := NewTestIGD(t, mode.options)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { d.Close() })
				d.SetUPnPHandler(http.HandlerFunc(portmapTestHTTP))
				w := portmapTestStart(t, reference)
				if reference {
					w.line(t, "PROBE ")
				}
				first := w.line(t, "MAP ")
				if !strings.HasPrefix(first, "MAP "+firstIP+" ") {
					t.Fatalf("bad initial mapping %s", first)
				}
				if !reference {
					fields := strings.Fields(first)
					flags := fmt.Sprintf("%d %d %d", boolInt(mode.options.UPnP), boolInt(mode.options.PMP), boolInt(mode.options.PCP))
					if strings.Join(fields[3:], " ") != flags {
						t.Fatalf("probe: %s want %s", first, flags)
					}
				}
				checkPortmapRenewal(t, w, mode.name, changedIP, first)
				w.stop(t)
				if !reference {
					usage, err := memory.Parse(w.stderr.String())
					portmapCheckMemory(t, usage, err)
				}

				capture := portmapMappingCapture(t, mode.name)
				label := "c"
				if reference {
					label = "go"
				}
				artifact := filepath.Join(portmapEnv.artifacts, mode.name+"-"+label+".txt")
				if err = os.WriteFile(artifact, []byte(strings.Join(capture, "\n")+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				actual := portmapTestNormalize(t, capture)
				if reference {
					expected = actual
				} else if strings.Join(expected, "\n") != strings.Join(actual, "\n") {
					t.Fatalf("wire differs\nGo:\n%s\nC:\n%s", strings.Join(expected, "\n"), strings.Join(actual, "\n"))
				}
				d.Close()
			}
		})
	}
}

func portmapMappingCapture(t *testing.T, name string) []string {
	t.Helper()
	// Wait for the fire-and-forget UDP delete to reach the server.
	var capture []string
	var maps, deletes int
	wait, cancel := context.WithTimeout(context.Background(), time.Second)
	err := sys.WaitFor(wait, func() (bool, error) {
		portmapTestCaptureMu.Lock()
		capture = append([]string(nil), portmapTestCapture...)
		portmapTestCaptureMu.Unlock()
		maps, deletes = portmapTestCountPCP(capture)
		if !strings.HasPrefix(name, "pcp") {
			maps = int(portmapTestMaps.Load())
			deletes = int(portmapTestDeletes.Load())
		}
		return maps >= 3 && deletes == 1, nil
	})
	cancel()
	if err != nil {
		t.Fatalf("lifecycle maps=%d deletes=%d", maps, deletes)
	}
	if portmapTestBadDelete.Load() {
		t.Fatal("deleted the wrong UPnP external port")
	}
	return capture
}

func checkPortmapRenewal(t *testing.T, w *portmapTestWorker, name, changedIP, first string) {
	t.Helper()
	step := 2
	if strings.HasPrefix(name, "upnp") {
		step = 3601
	}
	fmt.Fprintf(w.input, "t %d\n", step)
	renew := w.line(t, "MAP ")
	if strings.Join(strings.Fields(first)[:3], " ") != strings.Join(strings.Fields(renew)[:3], " ") {
		t.Fatalf("renewal changed endpoint: %s -> %s", first, renew)
	}
	portmapTestExternal.Store(2)
	fmt.Fprintln(w.input, "t 3601")
	changed := w.line(t, "MAP ")
	if !strings.HasPrefix(changed, "MAP "+changedIP+" ") {
		t.Fatalf("external IP change not reported: %s", changed)
	}
}

// A silent service keeps its own discovery lifetime while another is learned.
func portmapTestDiscoveryCache(t *testing.T) {
	t.Run("discovery-negative-cache", func(t *testing.T) {
		d, err := NewTestIGD(t, TestIGDOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		w := portmapTestStart(t, false)
		w.line(t, "ERROR ")
		portmapTestPMP.Store(true)
		defer portmapTestPMP.Store(false)
		fmt.Fprintln(w.input, "t 6")
		w.line(t, "MAP ")
		w.stop(t)
	})
	t.Run("discovery-cache-lifetimes", func(t *testing.T) {
		d, err := NewTestIGD(t, TestIGDOptions{PMP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		w := portmapTestStart(t, false, "-probe")
		w.line(t, "PROBE 0 0 1 0")
		portmapTestPMP.Store(false)
		defer portmapTestPMP.Store(true)
		// Learning UPnP five minutes later must not extend PMP's lifetime.
		d.Close()
		d, err = NewTestIGD(t, TestIGDOptions{UPnP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		fmt.Fprintln(w.input, "t 300\np")
		w.line(t, "PROBE 0 1 1 0")
		fmt.Fprintln(w.input, "t 301\np")
		w.line(t, "PROBE 0 1 0 0")
		w.stop(t)
	})
}

// Change actual namespace routes while the short PMP lease is still valid.
func portmapTestRoutes(t *testing.T) {
	for _, change := range []string{"gateway", "source", "loss"} {
		t.Run("route-"+change, func(t *testing.T) {
			ns := portmapEnv.ns
			defer portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.2")
			portmapTestIP(t, "addr", "replace", "10.77.0.3/24", "dev", "pmg0")
			portmapTestIP(t, "-n", ns, "addr", "replace", "10.77.0.4/24", "dev", "pmc0")
			portmapTestExternal.Store(1)
			portmapTestLease.Store(120)
			defer portmapTestLease.Store(0)
			portmapTestPoison.Store(false)
			d, err := NewTestIGD(t, TestIGDOptions{PMP: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				d.Close()
				portmapTestGateway = "10.77.0.1"
			}()
			w := portmapTestStart(t, false)
			w.line(t, "MAP 203.0.113.1 ")
			portmapTestExternal.Store(2)
			switch change {
			case "gateway":
				d.Close()
				portmapTestGateway = "10.77.0.3"
				d, err = NewTestIGD(t, TestIGDOptions{PMP: true})
				if err != nil {
					t.Fatal(err)
				}
				portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.3", "dev", "pmc0", "src", "10.77.0.2")
			case "source":
				portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.4")
			case "loss":
				portmapTestIP(t, "-n", ns, "route", "del", "default")
			}
			// Renew inside the discovery cache lifetime, well before lease expiry.
			fmt.Fprintln(w.input, "t 61")
			if change == "loss" {
				w.line(t, "ERROR 101")
			} else {
				if line := w.line(t, ""); line != "WITHDRAWN" {
					t.Fatalf("first event after %s change = %q, want withdrawal", change, line)
				}
				w.line(t, "MAP 203.0.113.2 ")
			}
			w.stop(t)
		})
	}
}
func portmapTestXML(t *testing.T) {
	t.Helper()
	valid := "<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>../control?a=1&amp;b=2</controlURL></service></serviceList></device></root>"
	for _, tc := range []struct{ name, doc, path string }{
		{"relative-control", strings.Replace(valid, "../control?a=1&amp;b=2", "control", 1), "/control"},
		{"xml-absolute-query-only", strings.Replace(valid, "../control?a=1&amp;b=2", "http://10.77.0.1:1234?ctl=1", 1), "/?ctl=1"},
		{"xml-bom", "\xef\xbb\xbf<?xml version='1.0'?>" + valid, "/control?a=1&b=2"},
		{"xml-encoding", "<?xml version='1.0' encoding='uTf-8'?>" + valid, "/control?a=1&b=2"},
		{"xml-stylesheet", "<?xml version='1.0'?><?xml-stylesheet type='text/xsl' href='render.xsl'?>" + valid, "/control?a=1&b=2"},
		{"xml-processing-instructions", strings.Replace(valid, "control?a=", "con<?router?>trol?a=", 1) + "<?done?>", "/control?a=1&b=2"},
		{"xml-empty-base", strings.Replace(valid, "<root>", "<root><URLBase/>", 1), "/control?a=1&b=2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(portmapTestBinary(), "-xml")
			cmd.Stdin = strings.NewReader(tc.doc)
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != "XML 1 "+tc.path+"\n" {
				t.Fatalf("XML: %v %q, want path %s", err, out, tc.path)
			}
		})
	}
	cases := []struct {
		doc  string
		good bool
	}{
		{googleWifiRootDescXML, true}, {pfSenseRootDescXML, true}, {mikrotikRootDescXML, true}, {huaweiRootDescXML, true}, {valid, true},
		{strings.Replace(valid, "<controlURL>", "<controlURL><!-- comment -->", 1), true},
		{strings.Replace(valid, "../control?a=1&amp;b=2", "<![CDATA[/control]]>", 1), true},
		{strings.Replace(valid, "../control?a=1&amp;b=2", "/control?x=&#49;", 1), true},
		{strings.Replace(valid, "<root>", "<root a='1' a='2'>", 1), false},
		{strings.Replace(valid, "<root>", "<root 1bad='1'>", 1), false},
		{strings.Replace(valid, "<root>", "<root a=noquotes>", 1), false},
		{strings.Replace(valid, "<root>", "<root><x>&bomb;</x>", 1), false},
		{strings.Replace(valid, "<root>", "<root><x>&#xD800;</x>", 1), false},
		{strings.Replace(valid, "<root>", "<root><x>\xff</x>", 1), false},
		{strings.Replace(valid, "<root>", "<root><x>\x00</x>", 1), false},
		{strings.Replace(valid, "<root>", "<root><x>]]></x>", 1), false},
		{strings.Replace(valid, "<root>", "<root><!-- invalid -- comment -->", 1), false},
		{strings.Replace(valid, "<root>", "<root><x/><a::b/>", 1), false},
		{"<!DOCTYPE root [<!ENTITY bomb SYSTEM 'file:///etc/passwd'>]>" + valid, false},
		{"<?xml version='1.1'?>" + valid, false},
		{"<?xml version='1.0' version='1.0'?>" + valid, false},
		{"<?xml nonsense?>" + valid, false},
		{"<?XML?>" + valid, false},
		{"<?router missing-end" + valid, false},
		{"<?router?invalid?>" + valid, false},
		{valid + "<root/>", false}, {valid[:len(valid)-1], false},
		{strings.Replace(valid, "</service>", "<controlURL>/other</controlURL></service>", 1), false},
		{strings.Replace(valid, "<root>", "<root><padding>"+strings.Repeat("x", 16384)+"</padding>", 1), false},
		{strings.Replace(valid, "<root>", "<root>"+strings.Repeat("<x>", 33)+strings.Repeat("</x>", 33), 1), false},
		{strings.Replace(valid, "../control?a=1&amp;b=2", "/"+strings.Repeat("x", 384), 1), false},
	}
	for i, tc := range cases {
		cmd := exec.Command(portmapTestBinary(), "-xml")
		cmd.Stdin = strings.NewReader(tc.doc)
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.good {
			t.Fatalf("XML case %d good=%v: %v %s", i, tc.good, err, out)
		}
	}
	t.Logf("XML: %d real-router and hostile documents", len(cases))
}

// portmapCheckMemory fails t when our process's memory, or reading it, failed.
func portmapCheckMemory(t *testing.T, usage memory.Usage, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	t.Log(usage)
	if err := usage.Check(); err != nil {
		t.Fatal(err)
	}
}
