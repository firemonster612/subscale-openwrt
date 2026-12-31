// The DERP check's phases, each continuing from the state the previous one left.

package check

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

// Commands test/magic/derpcheck.c reads on stdin, one byte each. Each but
// derpDropped and derpBackpressure is answered by "sent <command>".
const (
	derpSend         = 's' // followed by a big-endian uint32 size: send a patterned packet to Go
	derpPing         = 'p'
	derpPreferred    = 'h' // NotePreferred
	derpDropped      = 'd' // report the dropped packet count
	derpBackpressure = 'b' // fill the socket until a send is rejected
)

// command sends op and waits for the C client's acknowledgement.
func (c *derpCase) command(ctx context.Context, op byte, size int) error {
	request := []byte{op}
	if op == derpSend {
		request = binary.BigEndian.AppendUint32(request, uint32(size))
	}
	if err := c.p.send(string(request)); err != nil {
		return err
	}
	return c.p.expect(ctx, "sent "+string(op))
}

// derpMetric reads one of the server's expvar metrics.
func derpMetric(d *derpserver.Server, name string) (any, error) {
	var metrics map[string]any
	if err := json.Unmarshal([]byte(d.ExpVar(false).String()), &metrics); err != nil {
		return nil, err
	}
	return metrics[name], nil
}

// checkHandshakes checks the C client's four connections: each sends Go's
// ClientInfo and HTTP request, and each reports itself connected.
func (c *derpCase) checkHandshakes(ctx context.Context, reference *http.Request) error {
	clients := make(map[key.NodePublic]*derpTestConn)
	for range 4 {
		e, err := derpObserve(ctx, c.events, derp.FrameClientInfo)
		if err != nil {
			return err
		}
		if len(e.body) < 32 {
			return fmt.Errorf("short ClientInfo")
		}
		pub := key.NodePublicFromRaw32(mem.B(e.body[:32]))
		plaintext, ok := c.serverKey.OpenFrom(pub, e.body[32:])
		if !ok || string(plaintext) != `{"version":2,"CanAckPings":true}` {
			return fmt.Errorf("ClientInfo mismatch: %q", plaintext)
		}
		clients[pub] = e.conn
		r := <-c.requests
		if r.Method != reference.Method || r.URL.Path != reference.URL.Path || !reflect.DeepEqual(r.Header, reference.Header) {
			return fmt.Errorf("HTTP request differs from Go: %v", r)
		}
	}
	connected := map[string]bool{}
	for range 4 {
		line, err := c.p.line(ctx)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, "state ") || !strings.HasSuffix(line, " 1 0") || connected[line] {
			return fmt.Errorf("handshake event %q", line)
		}
		connected[line] = true
	}
	// test/magic/derpcheck.c's first client.
	c.cKey = fixedNodeKey(65).Public()
	c.tap = clients[c.cKey]
	if c.tap == nil || len(clients) != 4 {
		return fmt.Errorf("four distinct C client identities missing")
	}
	return nil
}

// checkPackets drops an oversized packet, then exchanges packets of many sizes in order.
func (c *derpCase) checkPackets(ctx context.Context) error {
	// Oversized packets are discarded in full; the following control frame and
	// ping prove the stream remains synchronized and usable.
	oversized := make([]byte, 32+derp.MaxPacketSize)
	copy(oversized, c.goKey.Public().AppendTo(nil))
	if err := c.tap.frame(derp.FrameRecvPacket, oversized); err != nil {
		return err
	}
	if err := c.tap.frame(derp.FrameKeepAlive, nil); err != nil {
		return err
	}
	if err := c.p.expect(ctx, "keepalive"); err != nil {
		return err
	}
	if err := c.p.send(string(derpDropped)); err != nil {
		return err
	}
	if err := c.p.expect(ctx, "dropped 1"); err != nil {
		return err
	}
	lengths := []int{0, 1, 1280, 1923}
	for i := range 100 {
		lengths = append(lengths, 128+i)
	}
	for seq, size := range lengths {
		if err := c.command(ctx, derpSend, size); err != nil {
			return err
		}
		if err := derpGoRecv(ctx, c.gc, c.cKey, seq, size); err != nil {
			return err
		}
		packet := make([]byte, size)
		for i := range packet {
			packet[i] = byte(seq + i*17)
		}
		if err := c.gc.Send(c.cKey, packet); err != nil {
			return err
		}
		if err := c.p.expect(ctx, fmt.Sprintf("packet %d %d", seq, size)); err != nil {
			return err
		}
	}
	return nil
}

// checkBackpressure pauses server reads until the client's socket stalls.
// Repeated rejected sends must neither grow its pending frame nor encrypt
// records. A NotePreferred that cannot be queued then goes out once the buffer drains.
func (c *derpCase) checkBackpressure(ctx context.Context) error {
	c.tap.readMu.Lock()
	err := c.p.send(string(derpBackpressure))
	if err == nil {
		err = c.p.expect(ctx, "backpressure")
	}
	if err == nil {
		err = c.command(ctx, derpPreferred, 0)
	}
	c.tap.readMu.Unlock()
	if err != nil {
		return err
	}
	if err = c.p.expect(ctx, "drained"); err != nil {
		return err
	}
	if e, err := derpObserve(ctx, c.events, derp.FrameNotePreferred); err != nil || !bytes.Equal(e.body, []byte{1}) {
		return fmt.Errorf("NotePreferred after backpressure: %v %v", e.body, err)
	}
	return nil
}

// checkPingPreferred pings both ways, marks the C client preferred, and
// closes Go's client.
func (c *derpCase) checkPingPreferred(ctx context.Context) error {
	if err := c.command(ctx, derpPing, 0); err != nil {
		return err
	}
	if err := c.p.expect(ctx, "pong"); err != nil {
		return err
	}
	if err := c.tap.frame(derp.FramePing, []byte("server!!")); err != nil {
		return err
	}
	e, err := derpObserve(ctx, c.events, derp.FramePong)
	if err != nil {
		return err
	}
	if e.conn != c.tap || string(e.body) != "server!!" {
		return fmt.Errorf("server ping reply mismatch")
	}
	if err = c.command(ctx, derpPreferred, 0); err != nil {
		return err
	}
	e, err = derpObserve(ctx, c.events, derp.FrameNotePreferred)
	if err != nil {
		return err
	}
	if !bytes.Equal(e.body, []byte{1}) {
		return fmt.Errorf("NotePreferred payload")
	}
	if err = sys.WaitFor(ctx, func() (bool, error) {
		homes, err := derpMetric(c.server, "gauge_current_home_connections")
		return homes == float64(1), err
	}); err != nil {
		return err
	}
	if err = c.gc.Close(); err != nil {
		return err
	}
	return c.p.expect(ctx, "gone 0")
}

// checkServerInfoLimit exercises Go's entire receive bound without a large
// assembly buffer. ServerInfo's authenticated prefix must still configure the rate limiter.
func (c *derpCase) checkServerInfoLimit(ctx context.Context) error {
	prefix, suffix := `{"version":2,"TokenBucketBytesPerSecond":1024,"TokenBucketBytesBurst":37,"padding":"`, `"}`
	info := []byte(prefix + strings.Repeat("x", (1<<20)-40-len(prefix)-len(suffix)) + suffix)
	if err := c.tap.frame(derp.FrameType(0xfe), make([]byte, 1<<20)); err != nil {
		return err
	}
	if err := c.tap.frame(derp.FrameServerInfo, c.serverKey.SealTo(c.cKey, info)); err != nil {
		return err
	}
	// One empty packet fits the 37-byte burst; a one-byte packet never fits.
	if err := c.tap.frame(derp.FrameKeepAlive, nil); err != nil {
		return err
	}
	if err := c.p.expect(ctx, "keepalive"); err != nil {
		return err
	}
	before, err := c.packetsReceived()
	if err != nil {
		return err
	}
	if err := c.sendThenPing(ctx, 0); err != nil {
		return err
	}
	allowed, err := c.packetsReceived()
	if err != nil || allowed != before+1 {
		return fmt.Errorf("ServerInfo burst: packets before=%v after=%v: %v", before, allowed, err)
	}
	if err := c.sendThenPing(ctx, 1); err != nil {
		return err
	}
	after, err := c.packetsReceived()
	if err != nil || after != allowed {
		return fmt.Errorf("ServerInfo rate limiter: packets before=%v after=%v: %v", allowed, after, err)
	}
	return nil
}

// sendThenPing sends a size-byte packet, then pings; the pong proves the
// server has handled the packet.
func (c *derpCase) sendThenPing(ctx context.Context, size int) error {
	if err := c.command(ctx, derpSend, size); err != nil {
		return err
	}
	if err := c.command(ctx, derpPing, 0); err != nil {
		return err
	}
	return c.p.expect(ctx, "pong")
}

func (c *derpCase) packetsReceived() (float64, error) {
	count, err := derpMetric(c.server, "packets_received")
	if n, ok := count.(float64); ok || err != nil {
		return n, err
	}
	return 0, fmt.Errorf("packets_received metric %v", count)
}

// checkFrames sends frames the client skips or reports.
func (c *derpCase) checkFrames(ctx context.Context) error {
	for _, item := range []struct {
		t     derp.FrameType
		body  []byte
		event string
	}{
		{derp.FrameType(0xfe), []byte("skip"), ""},
		{derp.FrameForwardPacket, make([]byte, 64), ""},
		{derp.FramePeerPresent, make([]byte, 51), "present 51"},
		{derp.FrameKeepAlive, nil, "keepalive"},
		{derp.FrameHealth, []byte("test unhealthy"), "health 14 test unhealthy"},
		{derp.FrameHealth, nil, "health 0 "},
		{derp.FrameRestarting, []byte{0, 0, 0, 123, 0, 0, 1, 200}, "restarting 123 456"},
	} {
		if err := c.tap.frame(item.t, item.body); err != nil {
			return err
		}
		if item.event == "" {
			continue
		}
		if err := c.p.expect(ctx, item.event); err != nil {
			return err
		}
	}
	return nil
}

// checkClose closes the tapped connection; the client must report it.
func (c *derpCase) checkClose(ctx context.Context) error {
	if err := c.tap.Close(); err != nil {
		return err
	}
	line, err := c.p.line(ctx)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "state 0 0 ") || line == "state 0 0 0" {
		return fmt.Errorf("server close event %q", line)
	}
	return nil
}
