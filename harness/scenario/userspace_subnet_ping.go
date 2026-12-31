// Verify the reference's generated subnet echo headers and payloads.

package scenario

import (
	_ "embed"
	"fmt"
	"strings"

	"subscale/harness/sys"
)

func userspaceSubnetPingHeaders(r scenarioRun, a *node) error {
	st, err := a.status(r.ctx)
	if err != nil {
		return err
	}
	for _, src := range st.Self.TailscaleIPs {
		dst := "10.123.0.2"
		if strings.Contains(src, ":") {
			dst = "2001:db8:123::2"
		}
		out, err := sys.InNetns(r.ctx, a.netns(), "python3", "-c", subnetPingHeaders, src, dst).CombinedOutput()
		if err != nil {
			return fmt.Errorf("subnet echo headers %s: %v %s", dst, err, out)
		}
	}
	r.record("subnet.icmp.headers", "IPv4 ID, IPv6 flow label, TTL and payload passed")
	return nil
}

//go:embed scripts/subnet_ping_headers.py
var subnetPingHeaders string
