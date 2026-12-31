package main

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"subscale/harness/sys"
)

func TestUnknownCheckSelection(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"netfiltertransactioncheck", "typo"}, "unknown case"},
		{[]string{"netfiltertransactioncheck-reference", "typo"}, "unknown case"},
		{[]string{"tlscheck", "typo"}, "unknown mode"},
		{[]string{"routercheck", "typo"}, "unknown mode"},
		{[]string{"wgcheck", "typo"}, "unknown mode"},
		{[]string{"netfiltercheck", "typo"}, "unknown mode"},
		{[]string{"us-tcp-server", "invalid-address", "-", "typo"}, "unknown mode"},
		{[]string{"us-udp-server", "invalid-address", "typo"}, "unknown mode"},
		{[]string{"us-udp-lifetime", "invalid-address", "invalid-address", "-", "typo"}, "unknown implementation"},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel() // An invalid selector must fail before starting a check.
			if err := dispatch(ctx, test.args); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("dispatch(%q) = %v, want %q", test.args, err, test.want)
			}
		})
	}
}

func TestUnknownImplementation(t *testing.T) {
	if path, err := sys.ImplBinary("typo", "tailscale"); err == nil || !strings.Contains(err.Error(), "ref, ours") {
		t.Fatalf("ImplBinary(typo) = %q, %v, want an error listing ref, ours", path, err)
	}
}

func TestUnknownProbeSelection(t *testing.T) {
	for _, test := range []struct {
		script string
		args   []string
	}{
		{"doh_socket_probe", []string{"typo"}},
		{"magic_dns_socket_probe", []string{"typo"}},
		{"funnel_ingress_probe", []string{"invalid-peer", "-", "typo", "-"}},
		{"serve_tls_probe", []string{"invalid-address", "-", "typo"}},
		{"serve_tcp_probe", []string{"invalid-address", "1", "typo"}},
		{"serve_tcp_replace_probe", []string{"invalid-address", "-", "-", "typo"}},
		{"jailed_echo_client", []string{"invalid-address", "typo"}},
		{"quad100_http_probe", []string{"typo"}},
	} {
		t.Run(test.script, func(t *testing.T) {
			args := append([]string{"-B", "scenario/scripts/" + test.script + ".py"}, test.args...)
			out, err := exec.CommandContext(t.Context(), "unshare", append([]string{"-n", "python3"}, args...)...).CombinedOutput()
			if err == nil || !strings.Contains(string(out), "expected one of") {
				t.Fatalf("probe = %v, %s, want invalid selection error", err, out)
			}
		})
	}
}
