// Serve control, DERP and STUN on a LAN address, so nodes on other machines can log in.

package scenario

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func init() { command.Register("lan", lan) }

// lan prints the control URL for tailscale up --login-server and serves until SIGINT or SIGTERM.
func lan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	ip := fs.String("ip", "", "this machine's IPv4 address that the nodes can reach")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *ip == "" {
		return errors.New("lan requires -ip ADDRESS")
	}
	derp, err := sys.StartDERP(*ip)
	if err != nil {
		return err
	}
	defer derp.Close()
	control := &testcontrol.Server{DERPMap: derp.Map, Logf: logger.Discard, AllOnline: true, AllNodesSameUser: true}
	server, err := sys.ListenServer(*ip, control)
	if err != nil {
		return err
	}
	control.HTTPTestServer = server
	server.Start()
	defer func() { server.CloseClientConnections(); server.Close() }()
	fmt.Printf("lan: control %s\n", server.URL)
	<-ctx.Done()
	return nil
}
