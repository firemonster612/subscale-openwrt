// Send and verify a fixed amount of one-way TCP payload between test namespaces.

package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func init() {
	command.RegisterInternal("tun-bulk-sink", tunBulkSink)
	command.RegisterInternal("tun-bulk-send", tunBulkSend)
}

func tunBulkSink(_ context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: tun-bulk-sink ADDRESS")
	}
	ln, err := net.Listen("tcp4", args[1])
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println(ln.Addr())
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if err := tunBulkReceive(c); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
		}()
	}
}

func tunBulkReceive(c net.Conn) error {
	if err := c.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		return err
	}
	var size uint32
	if err := binary.Read(c, binary.BigEndian, &size); err != nil {
		return err
	}
	if size == 0 {
		return tunBulkReceiveTimed(c)
	}
	received, err := io.Copy(io.Discard, c)
	if err != nil {
		return err
	}
	if received != int64(size) {
		return fmt.Errorf("received %d bytes, want %d", received, size)
	}
	_, err = c.Write([]byte{1})
	return err
}

func tunBulkSend(ctx context.Context, args []string) error {
	if len(args) != 4 {
		return fmt.Errorf("usage: tun-bulk-send ADDRESS FLOWS BYTES_OR_DURATION")
	}
	flows, err := strconv.Atoi(args[2])
	if err != nil {
		return err
	}
	size, err := strconv.Atoi(args[3])
	var duration time.Duration
	if err != nil {
		duration, err = time.ParseDuration(args[3])
		if err != nil || duration <= 0 {
			return fmt.Errorf("invalid TCP transfer size or duration %q", args[3])
		}
	} else if size <= 0 || uint64(size) > uint64(^uint32(0)) {
		return fmt.Errorf("invalid TCP transfer size %d", size)
	}
	payload := make([]byte, 64<<10)
	results := make(chan error, flows)
	var group sync.WaitGroup
	for range flows {
		group.Go(func() { results <- tunBulkSendFlow(ctx, args[1], size, duration, payload) })
	}
	group.Wait()
	for range flows {
		if err := <-results; err != nil {
			return err
		}
	}
	return nil
}

func tunBulkSendFlow(ctx context.Context, address string, size int, duration time.Duration, payload []byte) error {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return err
	}
	defer c.Close()
	if duration != 0 {
		return tunBulkSendTimed(c.(*net.TCPConn), duration, payload)
	}
	if err := c.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		return err
	}
	if err := binary.Write(c, binary.BigEndian, uint32(size)); err != nil {
		return err
	}
	for remaining := size; remaining > 0; {
		n, err := c.Write(payload[:min(remaining, len(payload))])
		if err != nil {
			return err
		}
		remaining -= n
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(c, ack[:]); err != nil {
		return err
	}
	if ack[0] != 1 {
		return fmt.Errorf("unexpected receipt byte %d", ack[0])
	}
	return nil
}

type tunBulkReceipt struct {
	Bytes int64
	Hash  [sha256.Size]byte
}

func tunBulkReceiveTimed(c net.Conn) error {
	if err := c.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
		return err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, c)
	if err != nil {
		return err
	}
	var receipt tunBulkReceipt
	receipt.Bytes = n
	copy(receipt.Hash[:], hash.Sum(nil))
	return binary.Write(c, binary.BigEndian, receipt)
}

func tunBulkSendTimed(c *net.TCPConn, duration time.Duration, payload []byte) error {
	end := time.Now().Add(duration)
	if err := c.SetDeadline(end.Add(15 * time.Second)); err != nil {
		return err
	}
	if err := binary.Write(c, binary.BigEndian, uint32(0)); err != nil {
		return err
	}
	hash := sha256.New()
	writer := io.MultiWriter(c, hash)
	var total int64
	for time.Now().Before(end) {
		n, err := writer.Write(payload)
		if err != nil {
			return err
		}
		total += int64(n)
	}
	if err := c.CloseWrite(); err != nil {
		return err
	}
	var receipt tunBulkReceipt
	if err := binary.Read(c, binary.BigEndian, &receipt); err != nil {
		return err
	}
	if receipt.Bytes != total || !bytes.Equal(receipt.Hash[:], hash.Sum(nil)) || total == 0 {
		return fmt.Errorf("TCP payload verification failed: received %d bytes, sent %d", receipt.Bytes, total)
	}
	return nil
}

func startTunBulkSink(ctx context.Context, dst *node, address string) (string, func(), error) {
	self, err := sys.HarnessBinary()
	if err != nil {
		return "", nil, err
	}
	cmd := sys.InNetns(ctx, dst.netns(), self, "tun-bulk-sink", net.JoinHostPort(address, "0"))
	cmd.Stderr = os.Stderr
	out, _, stop, err := startReady(cmd)
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSpace(out), stop, nil
}

// sendTunBulk waits for the receiver to acknowledge the full payload of every flow.
func sendTunBulk(ctx context.Context, src *node, sink string, flows, bytes int) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	cmd := sys.InNetns(ctx, src.netns(), self, "tun-bulk-send", sink,
		strconv.Itoa(flows), strconv.Itoa(bytes/flows))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("TCP send from node%d: %w: %s", src.index, err, out)
	}
	return nil
}
