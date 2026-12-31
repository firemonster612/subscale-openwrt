// Record the reference's userspace Quad100 behavior through both SOCKS5 transports.

package scenario

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"subscale/harness/sys"
)

func proxyQuad100(r scenarioRun, n *node, stage string) error {
	r.record(stage+".magicdns", r.t.control.DNSConfig.Proxied)
	settings := []bool{false, true}
	if stage == "exit" {
		settings = []bool{true}
	}
	for _, accept := range settings {
		body, err := n.patchPrefs(r.ctx, fmt.Sprintf(`{"CorpDNSSet":true,"CorpDNS":%t}`, accept))
		if err != nil {
			return fail("proxy accept-dns: %v", err)
		}
		var prefs struct{ CorpDNS bool }
		if err := json.Unmarshal([]byte(body), &prefs); err != nil || prefs.CorpDNS != accept {
			return fail("proxy CorpDNS mismatch: %s %v", body, err)
		}
		out, err := proxyQuad100Run(r.ctx, n)
		if err != nil {
			return err
		}
		r.record(fmt.Sprintf("%s.quad100.accept-dns-%t", stage, accept), strings.Split(strings.TrimSpace(out), "\n"))
	}
	return nil
}
func proxyQuad100Run(ctx context.Context, n *node) (string, error) {
	out, err := sys.InNetns(ctx, n.netns(), "python3", "-c", proxySOCKSHelpers+proxyQuad100Probe).CombinedOutput()
	if err != nil {
		return "", fail("userspace Quad100 SOCKS5: %v: %s", err, out)
	}
	return string(out), nil
}

//go:embed scripts/proxy_socks_helpers.py
var proxySOCKSHelpers string

//go:embed scripts/proxy_quad100_probe.py
var proxyQuad100Probe string
