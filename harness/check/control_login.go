// Control login flows: Retry-After, authkeys, machine approval and interactive auth.

package check

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// checkLogin covers Retry-After, authkey with machine approval, and interactive
// login, each against its own testcontrol and a fresh C client.
func (s *controlSession) checkLogin(ctx context.Context) error {
	if err := s.checkAuthKeyLogin(ctx); err != nil {
		return err
	}
	if err := s.checkInteractiveLogin(ctx); err != nil {
		return err
	}
	fmt.Println("PASS: Retry-After, authkey, machine authorization, interactive Followup login")
	return nil
}

// registrationRateLimit answers the first registration with 429 and Retry-After: 1,
// and records when the client tried again. Other requests go to capture.
type registrationRateLimit struct {
	capture               func(*http.Request) (int, string, string)
	mu                    sync.Mutex
	rejectedAt, retriedAt time.Time
}

func (l *registrationRateLimit) intercept(r *http.Request) (int, string, string) {
	status, retry, msg := l.capture(r)
	if status != 0 || r.URL.Path != "/machine/register" {
		return status, retry, msg
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rejectedAt.IsZero() {
		l.rejectedAt = time.Now()
		return 429, "1", "slow down"
	}
	if l.retriedAt.IsZero() {
		l.retriedAt = time.Now()
	}
	return 0, "", ""
}

// retryDelay is how long the client waited after the 429 before registering again.
func (l *registrationRateLimit) retryDelay() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.retriedAt.Sub(l.rejectedAt)
}

func (s *controlSession) checkAuthKeyLogin(ctx context.Context) error {
	limit := &registrationRateLimit{capture: s.capture.intercept}
	// testcontrol accepts an arbitrary configured authkey; it does not mint keys.
	tc := &testcontrol.Server{
		RequireAuthKey:     "controlcheck-auth",
		RequireMachineAuth: true,
		MaybeRejectRequest: limit.intercept,
		Logf:               logger.Discard,
		DERPMap:            s.tc.DERPMap,
	}
	server := httptest.NewServer(tc)
	defer server.Close()
	tc.ExplicitBaseURL = server.URL
	auth, err := startControlProbe(ctx, controlProbeConfig{url: server.URL, hostinfo: s.hostpath, authkey: "controlcheck-auth", mode: "ephemeral"})
	if err != nil {
		return err
	}
	return errors.Join(s.authKeySteps(ctx, auth, tc, limit), auth.stop())
}

// authKeySteps registers through a 429, waits for machine approval, then logs out.
func (s *controlSession) authKeySteps(ctx context.Context, auth *controlProbe, tc *testcontrol.Server, limit *registrationRateLimit) error {
	first, err := auth.wait(ctx, func(e controlEvent) bool { return e.Poll })
	if err != nil {
		return err
	}
	if delay := limit.retryDelay(); delay < time.Second {
		return fmt.Errorf("Retry-After ignored: %v", delay)
	}
	if first.Authorized {
		return fmt.Errorf("unapproved machine reported authorized")
	}
	if !tc.CompleteDeviceApproval(tc.ExplicitBaseURL, tc.ExplicitBaseURL+"/admin", &s.nk) {
		return fmt.Errorf("device approval failed")
	}
	if _, err := auth.wait(ctx, func(e controlEvent) bool { return e.Poll && e.Authorized }); err != nil {
		return err
	}
	last, err := s.capture.lastRegistration(s.nk)
	if err != nil {
		return err
	}
	if !last.Ephemeral || last.Auth == nil || last.Auth.AuthKey != "controlcheck-auth" {
		return fmt.Errorf("ephemeral authkey fields differ: %+v", last)
	}
	if _, err := auth.command(ctx, controlLogout, controlLoggedOut); err != nil {
		return err
	}
	if last, err = s.capture.lastRegistration(s.nk); err != nil {
		return err
	}
	if last.Ephemeral {
		return fmt.Errorf("logout retained ephemeral flag")
	}
	return nil
}

func (s *controlSession) checkInteractiveLogin(ctx context.Context) error {
	tc := &testcontrol.Server{RequireAuth: true, MaybeRejectRequest: s.capture.intercept, Logf: logger.Discard, DERPMap: s.tc.DERPMap}
	server := httptest.NewServer(tc)
	defer server.Close()
	tc.ExplicitBaseURL = server.URL
	interactive, err := startControlProbe(ctx, controlProbeConfig{url: server.URL, hostinfo: s.hostpath, mode: "interactive"})
	if err != nil {
		return err
	}
	return errors.Join(interactiveSteps(ctx, interactive, tc), interactive.stop())
}

// interactiveSteps completes the auth URL the client reports and waits for it to poll.
func interactiveSteps(ctx context.Context, interactive *controlProbe, tc *testcontrol.Server) error {
	e, err := interactive.wait(ctx, func(e controlEvent) bool { return e.AuthURL != "" })
	if err != nil {
		return err
	}
	if !tc.CompleteAuth(e.AuthURL) {
		return fmt.Errorf("interactive auth URL was not registered")
	}
	_, err = interactive.wait(ctx, func(e controlEvent) bool { return e.Poll })
	return err
}
