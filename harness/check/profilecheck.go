// Replay the reviewer's profile-switch conntrack proof in both implementations.

package check

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os/exec"

	"go4.org/netipx"
	"subscale/harness/sys"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

func init() { registerModes("profilecheck", modes{"": profilecheck}) }

func profilecheck(ctx context.Context) error {
	var sb netipx.IPSetBuilder
	sb.AddPrefix(netip.MustParsePrefix("100.64.0.1/32"))
	local, err := sb.IPSet()
	if err != nil {
		return err
	}
	mk := func(src, dst string, sp, dp uint16) *packet.Parsed {
		udp := make([]byte, 8)
		binary.BigEndian.PutUint16(udp, sp)
		binary.BigEndian.PutUint16(udp[2:], dp)
		binary.BigEndian.PutUint16(udp[4:], 8)
		b := packet.Generate(packet.IP4Header{IPProto: ipproto.UDP,
			Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst)}, udp)
		p := new(packet.Parsed)
		p.Decode(b)
		return p
	}
	incoming := mk("100.64.0.2", "100.64.0.1", 2345, 1234)
	outgoing := mk("100.64.0.1", "100.64.0.2", 1234, 2345)
	a := filter.New(nil, nil, local, local, nil, logger.Discard)
	if a.RunIn(incoming, 0) != filter.Drop {
		return fmt.Errorf("reference allowed unestablished return flow")
	}
	a.RunOut(outgoing, 0)
	if a.RunIn(incoming, 0) != filter.Accept {
		return fmt.Errorf("reference dropped established return flow")
	}
	none := filter.NewAllowNone(logger.Discard, local)
	b := filter.New(nil, nil, local, local, none, logger.Discard)
	if b.RunIn(incoming, 0) != filter.Drop {
		return fmt.Errorf("reference retained profile A's flow in profile B")
	}
	if out, err := exec.CommandContext(ctx, sys.NativeBinary("profilecheck")).CombinedOutput(); err != nil {
		return fmt.Errorf("profile switch: %w: %s", err, out)
	}
	fmt.Println("profilecheck: fresh profile filter drops the previous account's return flow")
	return nil
}
