// Count loss and reordering of paced UDP datagrams through kernel TUN, in both directions.

package scenario

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
)

// Each pattern sends tunUDPCount datagrams at tunUDPRate per second.
const (
	tunUDPCount = 100000
	tunUDPRate  = 25000
)

// Payload sizes per pattern; a datagram carries its sequence number in its first 8 bytes.
var tunUDPPatterns = map[string][]int{
	"fixed": {1200},
	"mixed": {40, 1200, 200, 1200, 576, 64, 1000, 1200},
}

func init() {
	register(scenarioDef{name: "tun-udp", nodes: 2, byName: true, run: bodyRun(tunUDP)})
	command.RegisterInternal("tun-udp-sink", tunUDPSink)
	command.RegisterInternal("tun-udp-send", tunUDPSend)
}

func tunUDP(r scenarioRun) error {
	addresses, err := r.ipv4s()
	if err != nil {
		return err
	}
	for i, src := range r.nodes {
		if err := tunBulkDirect(r.ctx, src, addresses[1-i]); err != nil {
			return err
		}
	}
	r.record("direct", true)
	for _, pattern := range []string{"fixed", "mixed"} {
		for i, src := range r.nodes {
			dst := r.nodes[1-i]
			if err := tunUDPRun(r.ctx, src, dst, addresses[dst.index], pattern); err != nil {
				return err
			}
			r.record(fmt.Sprintf("node%d-to-node%d.%s", src.index, dst.index, pattern), "done")
		}
	}
	return nil
}

func tunUDPRun(ctx context.Context, src, dst *node, address, pattern string) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	sink := sys.InNetns(ctx, dst.netns(), self, "tun-udp-sink", net.JoinHostPort(address, "0"))
	sink.Stderr = os.Stderr
	listen, lines, stop, err := startReady(sink)
	if err != nil {
		return err
	}
	defer stop()
	send := sys.InNetns(ctx, src.netns(), self, "tun-udp-send", strings.TrimSpace(listen), pattern)
	if out, err := send.CombinedOutput(); err != nil {
		return fail("node%d to node%d UDP: %v: %s", src.index, dst.index, err, out)
	}
	result, err := lines.ReadString('\n')
	if err != nil {
		return err
	}
	fmt.Printf("TUN_UDP src=%d dst=%d pattern=%s sent=%d %s\n", src.index, dst.index, pattern, tunUDPCount, strings.TrimSpace(result))
	return nil
}

// tunUDPSink prints its address, then once a second passes without a datagram, the counts.
func tunUDPSink(_ context.Context, args []string) error {
	c, err := net.ListenPacket("udp4", args[1])
	if err != nil {
		return err
	}
	defer c.Close()
	// Room for scheduling stalls, so the count measures the tunnel, not this reader.
	if err := c.(*net.UDPConn).SetReadBuffer(8 << 20); err != nil {
		return err
	}
	fmt.Println(c.LocalAddr())
	seen := make([]bool, tunUDPCount)
	var received, reordered, duplicates, bad int
	highest := -1
	buf := make([]byte, 2048)
	deadline := 30 * time.Second
	for {
		if err := c.SetReadDeadline(time.Now().Add(deadline)); err != nil {
			return err
		}
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		deadline = time.Second
		if n < 8 || binary.BigEndian.Uint64(buf) >= tunUDPCount {
			bad++
			continue
		}
		seq := int(binary.BigEndian.Uint64(buf))
		switch {
		case seen[seq]:
			duplicates++
			continue
		case seq < highest:
			reordered++
		default:
			highest = seq
		}
		seen[seq] = true
		received++
	}
	fmt.Printf("received=%d lost=%d reordered=%d duplicates=%d malformed=%d\n",
		received, tunUDPCount-received, reordered, duplicates, bad)
	return nil
}

func tunUDPSend(_ context.Context, args []string) error {
	sizes, ok := tunUDPPatterns[args[2]]
	if !ok {
		return fmt.Errorf("unknown pattern %q", args[2])
	}
	c, err := net.Dial("udp4", args[1])
	if err != nil {
		return err
	}
	defer c.Close()
	buf := make([]byte, 1200)
	const burst = 25
	start := time.Now()
	for seq := range tunUDPCount {
		if seq%burst == 0 {
			// Pace packets against the monotonic send schedule.
			time.Sleep(time.Until(start.Add(time.Duration(seq) * time.Second / tunUDPRate)))
		}
		binary.BigEndian.PutUint64(buf, uint64(seq))
		if _, err := c.Write(buf[:sizes[seq%len(sizes)]]); err != nil {
			return fmt.Errorf("datagram %d: %w", seq, err)
		}
	}
	fmt.Println("sent " + strconv.Itoa(tunUDPCount))
	return nil
}
