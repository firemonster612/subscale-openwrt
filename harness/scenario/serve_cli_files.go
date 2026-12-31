// Compare service configuration files, export, drain and clear operations.

package scenario

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// serveCLIFileErrors are services files the reference rejects whole: each set-config must fail
// and leave the configuration that the first file set, and its advertisement, unchanged.
var serveCLIFileErrors = []struct{ config, service string }{
	{`[]`, ""},
	{`{"version":42}`, ""},
	{`{"version":"0.0.1","version":"0.0.1"}`, ""},
	{`{"version":"0.0.1","services":false}`, ""},
	{`{"version":"0.0.1","services":{"svc:a":{},"svc:a":{}}}`, ""},
	{`{"version":"0.0.1","services":{"svc:a":{"endpoints":{"tcp:80":"http://localhost:3000","tcp:\u0038\u0030":"http://localhost:3001"}}}}`, ""},
	{`{"version":"0.0.1","services":{"svc:a":{"endpoints":{"not~tcp:80":"http://localhost:3000"}}}}`, ""},
	{`{"version":"0.0.1","services":{"svc:a":{"endpoints":{"tcp:80":"bad"}}}}`, ""},
	{`{"version":"0.0.1","services":{"svc:a":{"endpoints":{"tcp:80":true}}}}`, ""},
	{`{"version":"0.0.1", "services": }`, ""},
	{"{\"version\":\"0.0.1\",\n /* no closing comment", ""},
	{`{"TCP":{"443":{"HTTPS":"true"}}}`, ""},
	{`{"Services":{"svc:x":{"TCP":{"oops":{}}}}}`, ""},
	{`{"version":"0.0.1","endpoints":5}`, "svc:example"},
	{`{"version":"0.0.1","endpoints":null}`, "svc:example"},
	{`{"version":"0.0.1","services":{"svc:example":{"endpoints":[]}}}`, ""},
	{`{"version":"0.0.1","endpoints":{"tcp:80":"http://localhost:3000"},"advertise":false}`, "svc:example"},
	{`{"version":"0.0.1","endpoints":{"tcp:80":"http://localhost:3000"},"advertised":"yes"}`, "svc:example"},
	{`{"version":"0.0.1","services":{"svc:example":{"version":"0.0.1","endpoints":{}}}}`, ""},
	{`{"version":"0.0.1","endpoints":{"tcp:80":"http://localhost:3000","tcp:080":"http://localhost:3001"}}`, "svc:example"},
	{`{"version":"0.0.1","endpoints":{"*":"TUN","tcp:80":"http://localhost:3000"}}`, "svc:example"},
}

func serveCLIFiles(ctx context.Context, s *serveClient) error {
	file := filepath.Join(s.node.dir, "services.json")
	const valid = `{"version":"0.0.1","services":{"svc:example":{"endpoints":{"tcp:443":"https://localhost:3000"}}}}`
	for _, fixture := range []struct{ config, service string }{
		{"{" + strings.Repeat(" ", 4096-len(valid)) + valid[1:], ""},
		{`{"version":"0.0.1","services":{"svc:example":{"endpoints":{"tcp:80":"http://unix:/run/backend.sock"},"advertised":false}}}`, ""},
		{`{"version":"0.0.1","services":{"svc:example":{"endpoints":{"tcp:2222":"tcp://localhost:22"}}}}`, ""},
		{`{"version":"0.0.1","endpoints":{"tcp:2222":"tcp://localhost:22"},"advertised":null}`, "svc:example"},
		{`{"version":"0.0.1","endpoints":{"tcp:8443":"tls-terminated-tcp://localhost:3000"}}`, "svc:example"},
		{`{"version":"0.0.1","endpoints":{"*":"TUN"}}`, "svc:example"},
		{`{"version":"0.0.1","endpoints":{"tcp:3001-3002":"tcp://localhost:4001-4002"}}`, "svc:example"},
		{`{"version":"0.0.1","endpoints":{"tcp:2000-2016":"tcp://127.0.0.1:9000-9016"}}`, "svc:example"},
		{`{"version":"0.0.1","services":{}}`, ""},
		{`{"note":"\u0000","TCP":{"80":{"HTTP":true}},"Services":{"svc:example":{"TCP":{"2222":{"TCPForward":"127.0.0.1:22"}}}}}`, ""},
	} {
		if err := os.WriteFile(file, []byte(fixture.config), 0o600); err != nil {
			return err
		}
		for _, args := range [][]string{
			serveSetConfig(file, fixture.service),
			{"serve", "status", "--json"},
			{"serve", "get-config", "--all"},
			{"serve", "get-config", "--service=svc:example"},
			{"serve", "drain", "svc:example"},
			{"serve", "advertise", "svc:example"},
			{"serve", "clear", "svc:example"},
		} {
			if err := serveCLICommand(ctx, s, args); err != nil {
				return err
			}
		}
	}
	if err := serveCLIRejectedFiles(ctx, s, file); err != nil {
		return err
	}
	return serveCLIExportTargets(ctx, s)
}

func serveCLIExportTargets(ctx context.Context, s *serveClient) error {
	for _, config := range []string{
		`{"TCP":{"42":{}}}`,
		`{"TCP":{"42":{"TCPForward":"localhost:00042"}}}`,
		`{"TCP":{"42":{"TCPForward":"localhost"}}}`,
		`{"TCP":{"42":{"TCPForward":"localhost:65536"}}}`,
		`{"TCP":{"80":{"HTTP":true}},"Web":{"a.tail.test:80":{"Handlers":{"/":{"Proxy":"http://localhost:003000"}}}}}`,
		`{"TCP":{"80":{"HTTP":true}},"Web":{"a.tail.test:80":{"Handlers":{"/":{"Proxy":"http://localhost:3000/path"}}}}}`,
		`{"TCP":{"80":{"HTTP":true}},"Web":{"a.tail.test:80":{"Handlers":{"/":{"Proxy":"localhost:3000"}}}}}`,
		`{"TCP":{"80":{"HTTP":true}},"Web":{"a.tail.test:80":{"Handlers":{"/":{"Proxy":"ftp://localhost:3000"}}}}}`,
	} {
		if code, reply, _, err := s.request(ctx, "POST", "{}", ""); err != nil || code != http.StatusOK {
			return fail("clearing service fixture: %d %s %v", code, reply, err)
		}
		body := fmt.Sprintf(`{"Services":{"svc:a":%s}}`, config)
		if code, reply, _, err := s.request(ctx, "POST", body, ""); err != nil || code != http.StatusOK {
			return fail("setting service fixture: %d %s %v", code, reply, err)
		}
		if err := serveCLICommand(ctx, s, []string{"serve", "get-config", "--all"}); err != nil {
			return err
		}
	}
	return serveCLICommand(ctx, s, []string{"serve", "clear", "svc:a"})
}

func serveCLIRejectedFiles(ctx context.Context, s *serveClient, file string) error {
	valid := `{"version":"0.0.1","services":{"svc:example":{"endpoints":{"tcp:443":"https://localhost:3000"}}}}`
	if err := os.WriteFile(file, []byte(valid), 0o600); err != nil {
		return err
	}
	if err := serveCLICommand(ctx, s, serveSetConfig(file, "")); err != nil {
		return err
	}
	for _, fixture := range serveCLIFileErrors {
		if err := os.WriteFile(file, []byte(fixture.config), 0o600); err != nil {
			return err
		}
		if err := serveCLICommand(ctx, s, serveSetConfig(file, fixture.service)); err != nil {
			return err
		}
	}
	return serveCLICommand(ctx, s, []string{"serve", "clear", "svc:example"})
}

// serveSetConfig is set-config for one service, or for --all when service is "".
func serveSetConfig(file, service string) []string {
	if service == "" {
		return []string{"serve", "set-config", "--all", file}
	}
	return []string{"serve", "set-config", "--service=" + service, file}
}
