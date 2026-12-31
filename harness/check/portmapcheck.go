// Exercise the C mapper and Go's client against an overlay of Go's own test IGD.

package check

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"subscale/harness/sys"
)

func init() { registerModes("portmapcheck", modes{"": portmapcheck}) }

// portmapTests are Go tests compiled into the pinned portmapper package. They
// live in testdata so the harness module's own builds and checks skip them.
//
//go:embed testdata/portmap/*_test.go
var portmapTests embed.FS

// sourcePatch replaces old with new in a pinned upstream file: exactly once,
// or every occurrence and at least one when all is set.
type sourcePatch struct {
	old, new string
	all      bool
}

func (p sourcePatch) apply(path, source string) (string, error) {
	n := strings.Count(source, p.old)
	if n == 0 || (n > 1 && !p.all) {
		return "", fmt.Errorf("%s: patch expects %q once, found it %d times; update the patch for the pinned source", path, p.old, n)
	}
	return strings.ReplaceAll(source, p.old, p.new), nil
}

// Each overlay file is pinned upstream source with these patches applied.
var portmapPatches = func() map[string][]sourcePatch {
	// The mapper reads the fixture's clock, except for socket deadlines.
	clock := sourcePatch{old: "time.Now()", new: "portmapTestNow()", all: true}
	dir := "/src/tailscale/net/portmapper/"
	return map[string][]sourcePatch{
		// testcontrol normally tells clients to disable UPnP. This fixture tests it.
		"/src/tailscale/tstest/integration/testcontrol/testcontrol.go": {
			{old: "node.Capabilities = append(node.Capabilities, nodecap.DisableUPnP)", new: ""},
		},
		// The upstream IGD intentionally has no PMP implementation. Retain its
		// discovery/parser machinery and wrap its sockets to complete the fixture.
		dir + "igd_test.go": {
			{old: `d.upnpConn, err = testListenUDP()`, new: `d.upnpConn, err = portmapTestListen(1900)`},
			{old: `d.pxpConn, err = testListenUDP()`, new: `d.pxpConn, err = portmapTestListen(5351)`},
			{old: `d.ts = httptest.NewServer(http.HandlerFunc(d.serveUPnPHTTP))`, new: `d.ts = httptest.NewUnstartedServer(http.HandlerFunc(d.serveUPnPHTTP))
listener, listenErr := net.Listen("tcp4", "10.77.0.1:0")
if listenErr != nil { return nil, listenErr }
d.ts.Listener.Close()
d.ts.Listener = listener
d.ts.Start()`},
			// Wrap only this run, leaving the pinned test helper unchanged on disk.
			{old: `func NewTestIGD(tb testenv.TB, t TestIGDOptions) (*TestIGD, error) {`, new: `func NewTestIGD(tb testenv.TB, t TestIGDOptions) (*TestIGD, error) {
if !portmapEnv.worker { portmapTestPMP.Store(t.PMP) }`},
		},
		dir + "portmapper.go": {clock, {old: "uc.SetReadDeadline(portmapTestNow().Add", new: "uc.SetReadDeadline(time.Now().Add"}},
		dir + "pcp.go":        {clock},
		dir + "upnp.go":       {clock},
	}
}()

func portmapcheck(ctx context.Context) error {
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	fmt.Printf("portmap artifacts: %s\n", dir)
	overlayPath, err := writePortmapOverlay(dir)
	if err != nil {
		return err
	}
	gateway := fmt.Sprintf("pmgw-%d", os.Getpid())
	client := fmt.Sprintf("pmcl-%d", os.Getpid())
	for _, ns := range []string{gateway, client} {
		if err = sys.IP(ctx, "netns", "add", ns); err != nil {
			return err
		}
		defer sys.IP(context.Background(), "netns", "del", ns)
		if err = sys.IP(ctx, "-n", ns, "link", "set", "lo", "up"); err != nil {
			return err
		}
	}
	if err = sys.IP(ctx, "link", "add", "pmg0", "netns", gateway, "type", "veth", "peer", "name", "pmc0", "netns", client); err != nil {
		return err
	}
	for _, c := range [][]string{
		{"-n", gateway, "addr", "add", "10.77.0.1/24", "dev", "pmg0"},
		{"-n", client, "addr", "add", "10.77.0.2/24", "dev", "pmc0"},
		{"-n", gateway, "link", "set", "pmg0", "up"},
		{"-n", client, "link", "set", "pmc0", "up"},
		{"-n", client, "route", "add", "default", "via", "10.77.0.1", "dev", "pmc0", "src", "10.77.0.2"},
	} {
		if err = sys.IP(ctx, c...); err != nil {
			return err
		}
	}
	cmd := sys.InNetns(ctx, gateway, "go", "test", "-mod=mod",
		"-modfile="+sys.HarnessModfile, "-overlay", overlayPath, "-count=1", "-timeout=180s", "-v",
		"-run", "^TestSubscalePortmap($|Endpoints$)", "tailscale.com/net/portmapper")
	cmd.Dir = sys.HarnessDir
	cmd.Env = append(os.Environ(), "SUBSCALE_PORTMAP_NS="+client, "SUBSCALE_PORTMAP_ARTIFACTS="+dir)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// writePortmapOverlay writes the patched upstream files and the portmap tests into dir,
// and returns the path of the go build overlay that puts them in the reference tree.
func writePortmapOverlay(dir string) (string, error) {
	replacements := map[string]string{}
	for path, patches := range portmapPatches {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		source := string(b)
		for _, p := range patches {
			if source, err = p.apply(path, source); err != nil {
				return "", err
			}
		}
		dst := filepath.Join(dir, filepath.Base(path))
		if err = os.WriteFile(dst, []byte(source), 0600); err != nil {
			return "", err
		}
		replacements[path] = dst
	}
	// Our tests join the upstream package through the same overlay.
	sources, err := fs.Glob(portmapTests, "testdata/portmap/*_test.go")
	if err != nil {
		return "", err
	}
	for _, source := range sources {
		b, e := portmapTests.ReadFile(source)
		if e != nil {
			return "", e
		}
		dst := filepath.Join(dir, path.Base(source))
		if err = os.WriteFile(dst, b, 0600); err != nil {
			return "", err
		}
		replacements["/src/tailscale/net/portmapper/"+path.Base(source)] = dst
	}
	overlay, err := json.Marshal(map[string]any{"Replace": replacements})
	if err != nil {
		return "", err
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	return overlayPath, os.WriteFile(overlayPath, overlay, 0600)
}
