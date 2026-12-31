// Compare c2n diagnostics, checking each implementation's runtime profile formats.

package scenario

import (
	"compress/gzip"
	"fmt"
	"io"
	"slices"
	"strings"
)

func c2nNormalizeDiagnostics(n *node, name string, out map[string]any) error {
	switch name {
	case "debug-metrics":
		if out["status"] == 200 {
			out["body"] = internalMetricStructure(out["body"].(string))
		}
	case "debug-goroutines", "debug-heap", "debug-allocs", "debug-logheap":
		omitted, err := n.omits("debug")
		if err != nil || omitted {
			return err
		}
		if err := checkC2NRuntime(n.impl.daemon == oursImpl, name, out["status"].(int), out["headers"].([]string), out["body"].(string)); err != nil {
			return err
		}
		clear(out)
		out["runtime"] = "verified"
	}
	return nil
}

func checkC2NRuntime(native bool, name string, status int, headers []string, body string) error {
	if native {
		if status == 501 && body == "feature not included in this build\n" &&
			slices.Contains(headers, "Content-Type: text/plain; charset=utf-8") &&
			slices.Contains(headers, "X-Content-Type-Options: nosniff") {
			return nil
		}
		return fmt.Errorf("native runtime reply: %d %v %q", status, headers, body)
	}
	if status != 200 {
		return fmt.Errorf("unexpected Go runtime reply: %d %v", status, headers)
	}
	if name == "debug-goroutines" {
		if !slices.Contains(headers, "Content-Type: text/plain") || !strings.Contains(body, "goroutine ") {
			return fmt.Errorf("invalid Go goroutine dump, headers %v", headers)
		}
		return nil
	}
	if name != "debug-logheap" {
		profile := strings.TrimPrefix(name, "debug-")
		if !slices.Contains(headers, "Content-Type: application/octet-stream") ||
			!slices.Contains(headers, "X-Content-Type-Options: nosniff") ||
			!slices.Contains(headers, "Content-Disposition: attachment; filename=\""+profile+"\"") {
			return fmt.Errorf("invalid Go %s profile headers: %v", profile, headers)
		}
	} else if !slices.Contains(headers, "Content-Type: application/x-gzip") {
		return fmt.Errorf("invalid Go logheap headers: %v", headers)
	}
	z, err := gzip.NewReader(strings.NewReader(body))
	if err != nil {
		return err
	}
	defer z.Close()
	if size, err := io.Copy(io.Discard, z); err != nil || size == 0 {
		return fmt.Errorf("invalid Go %s profile: %d bytes: %v", name, size, err)
	}
	return nil
}
