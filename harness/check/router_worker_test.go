package check

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"tailscale.com/wgengine/router"
)

func TestRouterSetRoundTrip(t *testing.T) {
	cfg := router.Config{
		LocalAddrs:        []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd7a:115c:a1e0::1/128")},
		Routes:            []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		LocalRoutes:       []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		SNATSubnetRoutes:  true,
		StatefulFiltering: false,
	}
	line := routerSet(cfg)
	if want := "S 2 1 1 1 0 100.64.0.1/32 fd7a:115c:a1e0::1/128 192.168.0.0/16 192.168.1.0/24"; line != want {
		t.Fatalf("routerSet = %q, want %q", line, want)
	}
	got, err := parseRouterSet(strings.Fields(line))
	if err != nil || !reflect.DeepEqual(*got, cfg) {
		t.Fatalf("parseRouterSet = %+v, %v; want %+v", got, err, cfg)
	}
}

func TestRouterStepsEncoding(t *testing.T) {
	// test/os/routercheck.c parses these exact lines.
	const subnets = "S 2 4 2 1 1 100.64.0.1/32 fd7a:115c:a1e0::1/128 100.64.0.2/32 fd7a:115c:a1e0::2/128 192.168.0.0/16 2001:db8::/32 192.168.1.0/24 2001:db8:1::/48"
	want := map[string]string{
		"subnets": subnets,
		"changed": "S 2 2 1 0 0 100.64.0.3/32 fd7a:115c:a1e0::3/128 100.64.0.2/32 192.168.0.0/16 192.168.2.0/24",
		"readd":   "S 3 2 1 0 0 100.64.0.4/32 fd7a:115c:a1e0::4/128 192.0.2.7/24 0.0.0.0/0 ::/0 192.168.0.0/16",
	}
	for _, step := range routerSteps {
		if w, ok := want[step.name]; ok && step.command != w {
			t.Errorf("%s = %q, want %q", step.name, step.command, w)
		}
	}
}
