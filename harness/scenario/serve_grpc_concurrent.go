// Keep 16 h2c requests open at once and check their backend connection is shared.

package scenario

import (
	"context"
	"net/http"
	"time"
)

const grpcConcurrent = 16

type serveGRPCGroup struct {
	arrived chan string
	release chan struct{}
}

func newServeGRPCGroup() *serveGRPCGroup {
	return &serveGRPCGroup{make(chan string, grpcConcurrent), make(chan struct{})}
}

func (g *serveGRPCGroup) arrive(req *http.Request) bool {
	g.arrived <- req.RemoteAddr
	select {
	case <-g.release:
		return true
	case <-req.Context().Done():
		return false
	}
}

func (g *serveGRPCGroup) run(ctx context.Context, client *http.Client) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	done := make(chan error, grpcConcurrent)
	for range grpcConcurrent {
		go func() { done <- serveGRPCEmptyRPC(ctx, client) }()
	}
	if err := g.waitAll(ctx, done); err != nil {
		return err
	}
	close(g.release)
	for range grpcConcurrent {
		if err := <-done; err != nil {
			return err
		}
	}
	return nil
}

func (g *serveGRPCGroup) waitAll(ctx context.Context, done <-chan error) error {
	var first string
	for i := range grpcConcurrent {
		select {
		case addr := <-g.arrived:
			if i == 0 {
				first = addr
			} else if addr != first {
				return fail("concurrent RPC %d used backend %s, first used %s", i+1, addr, first)
			}
		case err := <-done:
			return fail("concurrent RPC completed before release: %v", err)
		case <-ctx.Done():
			return fail("only %d concurrent backend RPCs arrived: %v", i, ctx.Err())
		}
	}
	return nil
}

func serveGRPCEmptyRPC(ctx context.Context, client *http.Client) error {
	resp, err := serveGRPCRequest(ctx, client, "/tcp/Concurrent", "application/grpc", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return serveGRPCTrailers(resp)
}
