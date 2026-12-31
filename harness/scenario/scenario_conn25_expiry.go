// Let both NAT tables sweep an idle flow after its registration changes.

package scenario

import (
	"fmt"
	"strings"
	"time"

	"tailscale.com/types/key"
)

func conn25ExpireFlows(r scenarioRun, _ [2]key.NodePublic, port string) error {
	probe := conn25Exchange{
		address: "198.19.0.1", port: port, protocol: "udp", reply: "backend", sourcePort: 37025,
	}
	if err := probe.run(r, 10*time.Second); err != nil {
		return err
	}
	ports, _, err := peerAPIPorts(r.ctx, r.t, r.nodes[1])
	if err != nil {
		return err
	}
	host := fmt.Sprintf("http://%s:%d", r.addresses[1], ports["peerapi4"])
	if err := conn25Peer(r, host, conn25PeerCase{
		"replace active mapping", "POST", conn25TransitPath,
		`{"transitIPs":[{"transitIP":"198.18.0.1","destinationIP":"192.0.2.91","app":"example"}]}`,
		`{"transitIPs":[{}]}`, 200,
	}); err != nil {
		return err
	}
	if err := probe.run(r, 10*time.Second); err != nil {
		return err
	}
	r.record("conn25 active flow", "kept the original destination")
	const sweepWindow = 8*time.Minute + time.Second // five minutes idle plus one sweep interval
	idleSince := time.Now()
	const countField = `"activeFlowCount":`
	if err := conn25WaitState(r, 0, sweepWindow, func(body string) bool {
		return strings.Count(body, countField) == 2 && strings.Count(body, countField+"0") == 2
	}); err != nil {
		return err
	}
	r.record("conn25 idle client flows", 0)
	// The two daemons can sweep at different times. Probing prematurely would
	// refresh an old connector flow and restart its idle period.
	timer := time.NewTimer(time.Until(idleSince.Add(sweepWindow)))
	defer timer.Stop()
	select {
	case <-r.ctx.Done():
		return r.ctx.Err()
	case <-timer.C:
	}
	probe.reply = "replacement"
	if err := probe.run(r, 10*time.Second); err != nil {
		return err
	}
	r.record("conn25 expired connector flow", "used the replacement destination")
	return nil
}
