// Compare TUN capture records from the LocalAPI socket and the CLI.

package scenario

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"subscale/harness/sys"
)

const capturePath = "/localapi/v0/debug-capture"

func init() {
	register(scenarioDef{name: "debug-capture", nodes: 2, setup: magicDNSSetup, acceptDNS: true,
		blocked: [][2]int{{0, 1}}, run: bodyRun(withAddresses(debugCapture))})
}

func debugCapture(r scenarioRun) error {
	n := r.nodes[1]
	omitted, err := n.omits("capture")
	if err != nil {
		return err
	}
	code, body, err := n.localAPIRequest(r.ctx, "GET", capturePath, "")
	if err != nil {
		return err
	}
	r.record("capture.method", localAPIStatus{Status: code, Body: body})
	if omitted {
		return nil
	}
	if err := captureAPI(r, n); err != nil {
		return err
	}
	return captureCLI(r, n)
}

func captureAPI(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	client := n.localAPIClient()
	defer client.transport.CloseIdleConnections()
	res, err := client.stream(ctx, "POST", capturePath, nil, nil, 0)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fail("capture: %s", res.Status)
	}
	r.record("capture.content-type", res.Header.Get("Content-Type"))
	return captureTraffic(ctx, r, res.Body, "api")
}

func captureCLI(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	cmd := n.cliCommand(ctx, 0, "debug", "capture", "-o", "-")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	err = captureTraffic(ctx, r, out, "cli")
	cancel()
	_ = cmd.Wait()
	if err != nil {
		return fmt.Errorf("capture CLI: %w (%s)", err, &stderr)
	}
	r.record("capture.stderr", stderr.String())
	return nil
}

func captureTraffic(ctx context.Context, r scenarioRun, stream io.Reader, label string) error {
	// A ping train gives the capture client time to attach and produces both paths.
	ping := sys.InNetns(ctx, r.nodes[0].netns(), "ping", "-c", "6", "-i", "0.2", "-W", "1", r.addresses[1])
	if err := ping.Start(); err != nil {
		return err
	}
	defer stopProcess(ping)
	var header [24]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return err
	}
	r.record("capture."+label+".header", fmt.Sprintf("%x", header))
	if _, err := magicDNSQuery(ctx, r.nodes[1], "100.100.100.100", "+notcp", [2]string{"extra.tail.test.", "A"}); err != nil {
		return err
	}
	if _, _, code, err := r.nodes[0].cli(ctx, "ping", "--size=8000", "--until-direct=false", "-c", "1", r.addresses[1]); err != nil || code != 0 {
		return fmt.Errorf("capture disco ping: exit %d: %v", code, err)
	}
	return capturePaths(r, stream, label)
}

func capturePaths(r scenarioRun, stream io.Reader, label string) error {
	paths := []int{0, 1, 2, 254}
	seen := make(map[int]uint32)
	for len(seen) < len(paths) {
		path, size, err := captureRecord(stream)
		if err != nil {
			return fmt.Errorf("capture %s paths %v: %w", label, seen, err)
		}
		if path >= 0 {
			seen[path] = size
		}
	}
	for _, path := range paths {
		r.record(fmt.Sprintf("capture.%s.path%d", label, path), seen[path])
	}
	return nil
}

func captureRecord(stream io.Reader) (int, uint32, error) {
	var header [16]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return -1, 0, err
	}
	sec := binary.LittleEndian.Uint32(header[:4])
	us := binary.LittleEndian.Uint32(header[4:8])
	size := binary.LittleEndian.Uint32(header[8:12])
	if size < 4 || size > 65535 || size != binary.LittleEndian.Uint32(header[12:]) || sec == 0 || us >= 1e6 {
		return -1, 0, fail("invalid pcap record %x", header)
	}
	pkt := make([]byte, size)
	if _, err := io.ReadFull(stream, pkt); err != nil {
		return -1, 0, err
	}
	path := int(binary.LittleEndian.Uint16(pkt[:2]))
	if pkt[2] != 0 || pkt[3] != 0 {
		return -1, 0, nil
	}
	switch {
	case path == 254:
		if err := checkCaptureDisco(pkt[4:]); err != nil {
			return -1, 0, err
		}
		// A padded DERP ping takes the streaming receive path in Subscale.
		if pkt[4] == 1 && len(pkt) > 7500 {
			return path, 1, nil
		}
		return -1, 0, nil
	case path == 2 && len(pkt) >= 44 && pkt[4] == 0x45 && pkt[13] == 17 &&
		bytes.Equal(pkt[16:20], []byte{100, 100, 100, 100}) && binary.BigEndian.Uint16(pkt[24:]) == 53:
		return path, 1, nil
	case path <= 1 && len(pkt) >= 32 && pkt[4] == 0x45 && pkt[13] == 1:
		return path, size, nil
	default:
		return -1, 0, nil
	}
}

func checkCaptureDisco(pkt []byte) error {
	if len(pkt) < 43 || pkt[0] > 1 {
		return fail("invalid disco capture header (%d bytes)", len(pkt))
	}
	addrLen := int(binary.LittleEndian.Uint16(pkt[35:37]))
	if addrLen != 4 && addrLen != 16 || len(pkt) < 39+addrLen+2 {
		return fail("invalid disco capture address length %d", addrLen)
	}
	zeroKey := bytes.Equal(pkt[1:33], make([]byte, 32))
	derpIP := bytes.Equal(pkt[37:37+addrLen], []byte{127, 3, 3, 40})
	if (pkt[0] == 1) != derpIP || zeroKey == derpIP || binary.LittleEndian.Uint16(pkt[33:35]) == 0 {
		return fail("invalid disco capture source")
	}
	plain := pkt[39+addrLen:]
	if int(binary.LittleEndian.Uint16(pkt[37+addrLen:])) != len(plain) || plain[0] < 1 || plain[0] > 9 {
		return fail("invalid disco capture plaintext (%d bytes)", len(plain))
	}
	return nil
}
