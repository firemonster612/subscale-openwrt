// Run reference daemons and the DERP/STUN relay they need against a local testcontrol.

package check

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

// controlReference starts the reference daemon in dir, with env added to its
// environment, and logs it in to url. TUN devices and routes live only inside
// the disposable dev container.
func controlReference(ctx context.Context, dir, url, hostname string, env ...string) (func(), error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	log, err := os.Create(filepath.Join(dir, "daemon.log"))
	if err != nil {
		return nil, err
	}
	cmd, err := sys.DaemonCommand(ctx, sys.RefBinary("tailscaled"), dir, "cc-"+filepath.Base(dir))
	if err != nil {
		log.Close()
		return nil, err
	}
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	stop := func() { cmd.Process.Kill(); cmd.Wait(); log.Close() }
	socket := sys.DaemonSocket(dir)
	if err = sys.WaitSocket(ctx, socket); err != nil {
		stop()
		return nil, err
	}
	cli := exec.CommandContext(ctx, sys.RefBinary("tailscale"), "--socket="+socket, "up",
		"--login-server="+url, "--hostname="+hostname, "--accept-dns=false", "--netfilter-mode=off", "--timeout=15s")
	cli.Env = append(os.Environ(), env...)
	if b, e := cli.CombinedOutput(); e != nil {
		stop()
		return nil, fmt.Errorf("reference up: %w: %s", e, b)
	}
	return stop, nil
}

// A local relay lets the real daemon reach Running without outside services.
func controlDERP() (*tailcfg.DERPMap, func(), error) {
	d := derpserver.New(key.NewNode(), logger.Discard)
	srv := httptest.NewTLSServer(derpserver.Handler(d))
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		srv.Close()
		d.Close()
		return nil, nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [512]byte
		for {
			n, addr, err := pc.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			tx, err := stun.ParseBindingRequest(b[:n])
			if err == nil {
				_, _ = pc.WriteToUDPAddrPort(stun.Response(tx, addr), addr)
			}
		}
	}()
	m := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {
			RegionID:   1,
			RegionCode: "test",
			Nodes: []*tailcfg.DERPNode{{
				Name:             "t1",
				RegionID:         1,
				HostName:         "127.0.0.1",
				IPv4:             "127.0.0.1",
				IPv6:             "none",
				STUNPort:         pc.LocalAddr().(*net.UDPAddr).Port,
				DERPPort:         srv.Listener.Addr().(*net.TCPAddr).Port,
				InsecureForTests: true,
				STUNTestIP:       "127.0.0.1",
			}},
		},
	}}
	return m, func() { pc.Close(); <-done; srv.CloseClientConnections(); srv.Close(); d.Close() }, nil
}

// Registration errors must reach the CLI through the backend IPN bus.
func checkRegistrationError(ctx context.Context, dir string) error {
	for _, failure := range []registrationRejection{
		{200, "", `{"Error":"authkey expired"}`, "authkey expired"},
		{429, "1", "slow down", "node registration rate limited; will retry after 1s"},
		{503, "601", "slow down", "node registration rate limited; will retry after 10m1s"},
	} {
		if err := checkRegistrationRejection(ctx, dir, failure); err != nil {
			return err
		}
	}
	return nil
}

type registrationRejection struct {
	code                  int
	retry, response, want string
}

func checkRegistrationRejection(ctx context.Context, dir string, failure registrationRejection) error {
	tc := &testcontrol.Server{Logf: logger.Discard, MaybeRejectRequest: func(r *http.Request) (int, string, string) {
		if r.URL.Path == "/machine/register" {
			return failure.code, failure.retry, failure.response
		}
		return 0, "", ""
	}}
	server := httptest.NewServer(tc)
	defer server.Close()
	tc.ExplicitBaseURL = server.URL
	var wantOut, wantErr string
	var wantCode int
	for _, impl := range []string{"ref", "ours"} {
		d := filepath.Join(dir, fmt.Sprintf("registration-%d-%s", failure.code, impl))
		if err := os.Mkdir(d, 0755); err != nil {
			return err
		}
		binary, err := sys.ImplBinary(impl, "tailscaled")
		if err != nil {
			return err
		}
		cmd, err := sys.DaemonCommand(ctx, binary, d, "k7-"+impl)
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		socket := sys.DaemonSocket(d)
		err = func() error {
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			if err := sys.WaitSocket(ctx, socket); err != nil {
				return err
			}
			cliBinary, err := sys.ImplBinary(impl, "tailscale")
			if err != nil {
				return err
			}
			cli := exec.CommandContext(ctx, cliBinary, "--socket="+socket, "up", "--login-server="+server.URL,
				"--auth-key=expired-key", "--accept-dns=false", "--netfilter-mode=off", "--timeout=2s")
			cli.Args[0] = "tailscale"
			var stdout, stderr bytes.Buffer
			cli.Stdout, cli.Stderr = &stdout, &stderr
			start := time.Now()
			err = cli.Run()
			elapsed := time.Since(start)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || elapsed >= time.Second || !strings.Contains(stderr.String(), "backend error: "+failure.want+"\n") {
				return fmt.Errorf("%s registration error after %v: %v stdout=%q stderr=%q", impl, elapsed, err, stdout.String(), stderr.String())
			}
			if impl == "ref" {
				wantOut, wantErr, wantCode = stdout.String(), stderr.String(), exit.ExitCode()
			} else if stdout.String() != wantOut || stderr.String() != wantErr || exit.ExitCode() != wantCode {
				return fmt.Errorf(
					"registration error differs: stdout=%q stderr=%q exit=%d; reference %q %q %d",
					stdout.String(),
					stderr.String(),
					exit.ExitCode(),
					wantOut,
					wantErr,
					wantCode,
				)
			}
			fmt.Printf("PASS: %s registration error in %v, stdout=%q stderr=%q exit=%d\n", impl, elapsed, stdout.String(), stderr.String(), exit.ExitCode())
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return nil
}
