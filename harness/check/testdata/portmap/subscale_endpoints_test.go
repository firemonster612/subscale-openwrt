// Report the endpoints real daemons upload to testcontrol from behind the test IGD.
package portmapper

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

type endpointReport struct {
	Endpoints []string
	Types     []tailcfg.EndpointType
	Portmap   map[string]any
}

type daemonUPNPMode int

const (
	daemonUPNPEnabled       daemonUPNPMode = iota
	daemonUPNPDisabledByEnv                // TS_DISABLE_UPNP
	daemonUPNPDisabledByCap                // tailcfg.NodeAttrDisableUPnP
)

func portmapDaemonReport(t *testing.T, opts portmapReportOptions) endpointReport {
	t.Helper()
	portmapTestExternal.Store(1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reports := make(chan endpointReport, 128)
	// A real STUN response keeps this test independent of HTTPS/ICMP fallback.
	pc, err := net.ListenPacket("udp4", "10.77.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		var b [2048]byte
		for {
			n, a, err := pc.ReadFrom(b[:])
			if err != nil {
				return
			}
			tx, err := stun.ParseBindingRequest(b[:n])
			if err == nil {
				pc.WriteTo(stun.Response(tx, a.(*net.UDPAddr).AddrPort()), a)
			}
		}
	}()
	derp := derpserver.New(key.NewNode(), logger.Discard)
	defer derp.Close()
	dl, err := net.Listen("tcp4", "10.77.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ds := httptest.NewUnstartedServer(derpserver.Handler(derp))
	ds.Listener.Close()
	ds.Listener = dl
	ds.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	ds.StartTLS()
	defer ds.Close()
	tc := &testcontrol.Server{Logf: logger.Discard, AllOnline: true, AllNodesSameUser: true,
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
				Name: "t1", RegionID: 1, HostName: "10.77.0.1", IPv4: "10.77.0.1", IPv6: "none",
				STUNPort: pc.LocalAddr().(*net.UDPAddr).Port, DERPPort: dl.Addr().(*net.TCPAddr).Port, InsecureForTests: true,
			}}},
		}},
	}
	if opts.disable == daemonUPNPDisabledByCap {
		tc.DefaultNodeCapabilities = &tailcfg.NodeCapMap{tailcfg.NodeAttrDisableUPnP: nil}
	}
	tc.HoldMapRequest = func(req *tailcfg.MapRequest) func() {
		if req.Hostinfo == nil || req.Hostinfo.NetInfo == nil || len(req.Endpoints) == 0 {
			return nil
		}
		ni, err := portmapNetInfoFields(req.Hostinfo.NetInfo)
		if err != nil {
			// A report this test cannot read must fail it, not read as "no port map fields".
			t.Errorf("NetInfo from the map request: %v", err)
			return nil
		}
		r := endpointReport{Types: append([]tailcfg.EndpointType(nil), req.EndpointTypes...), Portmap: map[string]any{}}
		for _, field := range []string{"HavePortMap", "UPnP", "PMP", "PCP"} {
			if value, ok := ni[field]; ok {
				r.Portmap[field] = value
			}
		}
		for i, ep := range req.Endpoints {
			// UPnP may choose a random external port. Check its type/order and
			// IP here; the mapper wire tests check the requested/assigned port.
			if i < len(r.Types) && r.Types[i] == tailcfg.EndpointPortmapped {
				ep = netip.AddrPortFrom(ep.Addr(), 4242)
			}
			r.Endpoints = append(r.Endpoints, ep.String())
		}
		select {
		case reports <- r:
		default:
		}
		return nil
	}
	ln, err := net.Listen("tcp4", "10.77.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(tc)
	srv.Listener.Close()
	srv.Listener = ln
	tc.HTTPTestServer = srv
	srv.Start()
	defer srv.Close()
	return portmapClientReport(t, ctx, srv.URL, reports, opts)
}

// portmapNetInfoFields returns the members ni sends on the wire, so an omitted one is absent.
func portmapNetInfoFields(ni *tailcfg.NetInfo) (map[string]any, error) {
	b, err := json.Marshal(ni)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	return fields, json.Unmarshal(b, &fields)
}

type portmapReportOptions struct {
	reference, supported bool
	disable              daemonUPNPMode
}

func portmapClientReport(t *testing.T, ctx context.Context, url string, reports <-chan endpointReport, opts portmapReportOptions) endpointReport {
	t.Helper()
	dir, err := os.MkdirTemp(portmapEnv.artifacts, "endpoints-")
	if err != nil {
		t.Fatal(err)
	}
	cmd, binary, socket := portmapEndpointCommand(t, dir, opts)
	log, err := os.Create(filepath.Join(dir, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sampler := memory.Watch(cmd.Process.Pid, binary)
	defer sampler.Finish()
	defer stopPortmapDaemon(cmd)
	if err := sys.WaitSocket(ctx, socket); err != nil {
		t.Fatalf("daemon socket: %v (%s)", err, dir)
	}
	portmapEndpointLogin(t, ctx, url, socket, dir)
	var last endpointReport
	renewing := false
	cacheProbed := false
	for {
		select {
		case last = <-reports:
			have, _ := last.Portmap["HavePortMap"].(bool)
			if have != opts.supported || len(last.Portmap) < 3 {
				continue
			}
			if opts.supported && (len(last.Types) == 0 || last.Types[0] != tailcfg.EndpointPortmapped) {
				continue
			}
			if !cacheProbed && last.Portmap["PMP"] == true {
				portmapTestPMP.Store(false)
				defer portmapTestPMP.Store(true)
				ns := portmapEnv.ns
				portmapTestIP(t, "-n", ns, "addr", "add", "10.77.0.9/24", "dev", "pmc0")
				defer portmapTestIP(t, "-n", ns, "addr", "del", "10.77.0.9/24", "dev", "pmc0")
				cacheProbed = true
				continue
			}
			if cacheProbed && !strings.Contains(strings.Join(last.Endpoints, " "), "10.77.0.9:12345") {
				continue
			}
			if last.Portmap["PCP"] == true {
				ns := portmapEnv.ns
				if !renewing {
					// Give this two-second lease time to reach RenewAfter,
					// then trigger the reference's ReSTUN via a real link event.
					portmapTestExternal.Store(2)
					// Use wall time because both daemon lease clocks run outside the fixture.
					time.Sleep(1200 * time.Millisecond)
					portmapTestIP(t, "-n", ns, "addr", "add", "10.77.0.9/24", "dev", "pmc0")
					defer portmapTestIP(t, "-n", ns, "addr", "del", "10.77.0.9/24", "dev", "pmc0")
					renewing = true
					continue
				}
				if !strings.HasPrefix(last.Endpoints[0], "203.0.113.2:") ||
					!strings.Contains(strings.Join(last.Endpoints, " "), "10.77.0.9:12345") {
					continue
				}
				foundOld := false
				for i, ep := range last.Endpoints {
					if ep == "203.0.113.1:4242" && last.Types[i] == tailcfg.EndpointPortmapped {
						foundOld = true
					}
				}
				if !foundOld {
					t.Fatalf("old mapped endpoint missing: %+v", last)
				}
			}
			if last.Portmap["UPnP"] == true {
				ns := portmapEnv.ns
				for _, args := range [][]string{{"-n", ns, "link", "add", "unrelated0", "type", "dummy"}, {"-n", ns, "link", "del", "unrelated0"}} {
					portmapTestIP(t, args...)
				}
				// Give the daemon time on the real clock to handle the link events.
				time.Sleep(300 * time.Millisecond)
			}
			if !opts.reference {
				usage, err := sampler.Finish()
				portmapCheckMemory(t, usage, err)
			}
			t.Logf("reference=%t report=%+v artifacts=%s", opts.reference, last, dir)
			return last
		case <-ctx.Done():
			t.Fatalf("endpoints timeout, reference=%t last=%+v (%s)", opts.reference, last, dir)
		}
	}
}

func stopPortmapDaemon(cmd *exec.Cmd) {
	cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cmd.Process.Kill()
		<-done
	}
}

func portmapEndpointCommand(t *testing.T, dir string, opts portmapReportOptions) (*exec.Cmd, string, string) {
	t.Helper()
	os.WriteFile(filepath.Join(dir, "no-env"), nil, 0600)
	impl := "ours"
	if opts.reference {
		impl = "ref"
	}
	binary, err := sys.ImplBinary(impl, "tailscaled")
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "sock")
	// Unlike sys.DaemonCommand, the port mapper runs, the state stays in memory
	// and the fixed port is the internal port every mapping requests.
	cmd := portmapTestInClient(binary,
		"--state=mem:", "--statedir="+dir, "--socket="+socket, "--tun=pmts0", "--port=12345")
	cmd.Env = append(os.Environ(), "TS_NO_LOGS_NO_SUPPORT=true", "TS_ASSUME_NETWORK_UP_FOR_TEST=1",
		"TS_PANIC_IF_HIT_MAIN_CONTROL=1", "TS_DEBUG_ENV_FILE="+filepath.Join(dir, "no-env"))
	if opts.disable == daemonUPNPDisabledByEnv {
		cmd.Env = append(cmd.Env, "TS_DISABLE_UPNP=1")
	}
	return cmd, binary, socket
}

func portmapEndpointLogin(t *testing.T, ctx context.Context, url, socket, dir string) {
	t.Helper()
	cli := sys.InNetns(ctx, portmapEnv.ns,
		sys.RefBinary("tailscale"), "--socket="+socket, "up", "--login-server="+url,
		"--accept-dns=false", "--netfilter-mode=off", "--timeout=10s")
	if out, err := cli.CombinedOutput(); err != nil {
		t.Fatalf("up: %v %s (%s)", err, out, dir)
	}
}

func TestSubscalePortmapEndpoints(t *testing.T) {
	if portmapEnv.ns == "" {
		t.Skip("harness only")
	}
	for _, mode := range []struct {
		name    string
		disable daemonUPNPMode
		options TestIGDOptions
	}{
		{"upnp", daemonUPNPEnabled, TestIGDOptions{UPnP: true}}, {"pmp", daemonUPNPEnabled, TestIGDOptions{PMP: true}},
		{"pcp", daemonUPNPEnabled, TestIGDOptions{PCP: true}}, {"none", daemonUPNPEnabled, TestIGDOptions{}},
		// The environment knob stops UPnP mapping; the node attribute also stops discovery.
		{"upnp-env-disabled", daemonUPNPDisabledByEnv, TestIGDOptions{UPnP: true}},
		{"upnp-cap-disabled", daemonUPNPDisabledByCap, TestIGDOptions{UPnP: true}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			portmapTestExternal.Store(1)
			portmapTestDescription.Store(pfSenseRootDescXML)
			portmapTestPoison.Store(false)
			portmapTestPermanent.Store(false)
			portmapTestIPv6.Store(false)
			d, err := NewTestIGD(t, mode.options)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			d.SetUPnPHandler(http.HandlerFunc(portmapTestHTTP))
			supported := mode.name != "none" && mode.disable == daemonUPNPEnabled
			portmapTestDeletes.Store(0)
			portmapTestMaps.Store(0)
			ref := portmapDaemonReport(t, portmapReportOptions{reference: true, supported: supported, disable: mode.disable})
			if mode.options.UPnP && supported && portmapTestDeletes.Load() == 0 {
				t.Fatal("reference did not delete UPnP mapping")
			}
			if mode.disable != daemonUPNPEnabled && portmapTestMaps.Load() != 0 {
				t.Fatal("reference mapped with UPnP disabled")
			}
			portmapTestDeletes.Store(0)
			got := portmapDaemonReport(t, portmapReportOptions{supported: supported, disable: mode.disable})
			if mode.options.UPnP && supported && portmapTestDeletes.Load() == 0 {
				t.Fatal("daemon did not delete UPnP mapping on shutdown")
			}
			if mode.disable != daemonUPNPEnabled && portmapTestMaps.Load() != 0 {
				t.Fatalf("daemon sent %d UPnP mapping requests with UPnP disabled", portmapTestMaps.Load())
			}
			if !reflect.DeepEqual(ref, got) {
				t.Fatalf("control reports differ:\nref %+v\nours %+v", ref, got)
			}
			want := map[string]any{"UPnP": mode.options.UPnP && mode.disable != daemonUPNPDisabledByCap, "PMP": mode.options.PMP, "PCP": mode.options.PCP}
			if supported {
				want["HavePortMap"] = true
			}
			if !reflect.DeepEqual(got.Portmap, want) {
				t.Fatalf("port-map fields = %v, want %v", got.Portmap, want)
			}
			external := "203.0.113.1:"
			if mode.options.PCP {
				external = "203.0.113.2:"
			}
			if supported && !strings.HasPrefix(got.Endpoints[0], external) {
				t.Fatal(got.Endpoints)
			}
		})
	}
}

// Drive renewal deterministically at the OS-clock seam, through magicsock's
// public endpoint/NetInfo callbacks rather than the mapper's private state.
func portmapTestMagic(t *testing.T) {
	t.Run("magic-renew-link-loss", func(t *testing.T) {
		portmapTestExternal.Store(1)
		portmapTestIPv6.Store(false)
		portmapTestPoison.Store(false)
		d, err := NewTestIGD(t, TestIGDOptions{PCP: true})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		w := portmapTestStart(t, false, "-magic")
		for {
			line := w.line(t, "MAGIC ")
			if strings.HasPrefix(line, "MAGIC NONE") {
				continue
			}
			if !strings.HasPrefix(line, "MAGIC 203.0.113.1 ") || !strings.Contains(line, " 3 ") ||
				!strings.Contains(line, "\"HavePortMap\":true") || !strings.Contains(line, "\"PCP\":true") {
				t.Fatalf("initial PCP mapping: want 203.0.113.1, portmapped type and HavePortMap/PCP=true; got %s", line)
			}
			break
		}
		portmapTestExternal.Store(4)
		fmt.Fprintln(w.input, "r")
		bound := w.line(t, "BOUND ")
		port, err := strconv.Atoi(strings.TrimPrefix(bound, "BOUND "))
		if err != nil || port == 12345 || port == 0 {
			t.Fatal(bound)
		}
		for {
			line := w.line(t, "MAGIC ")
			if strings.HasPrefix(line, "MAGIC 203.0.113.4 ") && strings.Contains(line, `"HavePortMap":true`) {
				break
			}
		}
		portmapTestCaptureMu.Lock()
		matched := false
		for _, line := range portmapTestCapture {
			packet, _ := hex.DecodeString(strings.TrimPrefix(line, "UDP "))
			if len(packet) == 60 && binary.BigEndian.Uint32(packet[4:]) != 0 &&
				int(binary.BigEndian.Uint16(packet[40:])) == port {
				matched = true
			}
		}
		portmapTestCaptureMu.Unlock()
		if !matched {
			t.Fatal("mapper did not follow rebound port", port)
		}
		portmapTestExternal.Store(2)
		fmt.Fprintln(w.input, "t 2")
		line := w.line(t, "MAGIC 203.0.113.2 ")
		if !strings.Contains(line, "\"HavePortMap\":true") {
			t.Fatalf("renewal after rebind: want 203.0.113.2 and HavePortMap=true; got %s", line)
		}
		ns := portmapEnv.ns
		portmapTestCaptureMu.Lock()
		_, beforeDeletes := portmapTestCountPCP(portmapTestCapture)
		portmapTestCaptureMu.Unlock()
		portmapTestExternal.Store(3)
		defer portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.2")
		for _, state := range []string{"down", "up"} {
			portmapTestIP(t, "-n", ns, "link", "set", "pmc0", state)
		}
		portmapTestIP(t, "-n", ns, "route", "replace", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.2")
		for {
			line = w.line(t, "MAGIC ")
			if strings.HasPrefix(line, "MAGIC 203.0.113.3 ") {
				break
			}
		}
		portmapTestCaptureMu.Lock()
		_, afterDeletes := portmapTestCountPCP(portmapTestCapture)
		portmapTestCaptureMu.Unlock()
		if beforeDeletes != afterDeletes {
			t.Fatal("network down released a lease on the unavailable link")
		}
		portmapTestIP(t, "-n", ns, "route", "del", "default")
		defer portmapTestIP(t, "-n", ns, "route", "add", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.2")
		line = w.line(t, "NETINFO ")
		// Go retains old external endpoint candidates for 5m10s, so the
		// endpoint set stays the same and is not re-uploaded
		// (endpointSetsEqual), while HavePortMap reflects whether the lease
		// itself is still present.
		if strings.Contains(line, "\"HavePortMap\":true") {
			t.Fatalf("route loss: want HavePortMap cleared; got %s", line)
		}
		w.stop(t)
	})
}
