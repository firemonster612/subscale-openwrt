// Compare token-to-auth-key login through testcontrol's API routes.

package scenario

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	register(scenarioDef{name: "up-oauth", nodes: 2, run: idleRun(upOAuth), line: rawLine,
		setup: func(r *scenarioRun) error {
			r.t.control.EnableOAuthRoutes("tskey-auth-oauth-fixture")
			return nil
		}})
}

func upOAuthCLI(r scenarioRun, n *node, verb string, want int, flags ...string) error {
	return upOAuthCLIEnv(r, n, verb, want, nil, flags...)
}

func upOAuthCLIEnv(r scenarioRun, n *node, verb string, want int, env []string, flags ...string) error {
	args := []string{verb, fmt.Sprintf("--hostname=node%d", n.index), "--login-server=" + r.t.url, "--accept-dns=false", "--netfilter-mode=off"}
	if verb == "up" {
		args = append(args, "--timeout=10s")
	}
	ctx, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	cmd := n.cliCommand(ctx, 0, append(args, flags...)...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	exit, err := processExitCode(cmd.Run())
	r.record("up-oauth.cli", map[string]any{"verb": verb, "exit": exit, "stdout": stdout.String(),
		"stderr": strings.ReplaceAll(stderr.String(), r.t.url, "<control>")})
	if err != nil || exit != want {
		return fmt.Errorf("%s: exit %d, want %d: %s%s %v", verb, exit, want, stdout.String(), stderr.String(), err)
	}
	return nil
}

func upOAuth(r scenarioRun) error {
	base := "&baseURL=" + url.QueryEscape(r.t.url)
	const tags = "--advertise-tags=tag:fixture"
	for _, n := range r.nodes {
		for _, flags := range [][]string{
			{"--auth-key=tskey-client-fixture" + "?x=1" + base, tags},
			{"--client-secret=tskey-client-fixture?ephemeral=wrong" + base, tags},
			{"--client-secret=tskey-client-fixture"},
			{"--client-secret=tskey-client-rejected?ephemeral=false&preauthorized=true" + base, tags},
			{"--client-secret=tskey-client-malformed?ephemeral=false&preauthorized=true" + base, tags},
			{"--client-secret=tskey-client-key-error?ephemeral=false&preauthorized=true" + base, tags},
			{"--client-id=fixture-client"},
			{"--client-id=fixture-client", "--id-token=fixture-jwt"},
			{"--client-id=fixture-client?wrong=true", "--id-token=fixture-jwt", tags},
			{"--client-id=fixture-client", "--id-token=rejected", tags},
		} {
			if err := upOAuthCLI(r, n, "up", 1, flags...); err != nil {
				return err
			}
		}
		jwt := filepath.Join(n.dir, "identity-token")
		if err := os.WriteFile(jwt, []byte("  fixture-jwt\n"), 0600); err != nil {
			return err
		}
		if err := upOAuthCLI(r, n, "up", 0, "--auth-key=tskey-client-empty?ephemeral=false&preauthorized=true"+base,
			"--client-id=fixture-client?preauthorized=true", "--id-token=file:"+jwt, tags); err != nil {
			return err
		}
		secret := filepath.Join(n.dir, "oauth-secret")
		if err := os.WriteFile(secret, []byte("tskey-client-form?ephemeral=false&preauthorized=true"+base+"\n"), 0600); err != nil {
			return err
		}
		if err := upOAuthCLI(r, n, "up", 0, "--force-reauth", "--client-secret=file:"+secret, tags); err != nil {
			return err
		}
		if err := upOAuthCLI(r, n, "login", 0, "--client-id=fixture-client?preauthorized=true", "--id-token=file:"+jwt, tags); err != nil {
			return err
		}
		github := []string{"ACTIONS_ID_TOKEN_REQUEST_URL=" + r.t.url + "/fixture/github-oidc?audience=old&api-version=2.0&%61udience=older",
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN=github-fixture"}
		if err := upOAuthCLIEnv(r, n, "login", 0, github, "--client-id=fixture-client?preauthorized=true",
			"--audience= api://fixture audience ", tags); err != nil {
			return err
		}
	}
	return nil
}
