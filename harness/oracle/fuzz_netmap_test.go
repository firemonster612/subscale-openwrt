package oracle

import (
	"math"
	"math/rand"
	"strings"
	"testing"

	"tailscale.com/tailcfg"
)

func TestNetmapEncodingFailure(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	if _, err := netmapReencode(r, []any{math.NaN()}); err == nil {
		t.Fatal("netmapReencode accepted NaN")
	}
	response := &tailcfg.MapResponse{DERPMap: &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {Latitude: math.NaN()}},
	}}
	if f := encodeNetmapResponses(r, []*tailcfg.MapResponse{response}); f.generateErr == nil || !strings.Contains(
		f.generateErr.Error(),
		"marshal map response",
	) {
		t.Fatalf("encodeNetmapResponses = %v, want map response marshal error", f.generateErr)
	}
}
