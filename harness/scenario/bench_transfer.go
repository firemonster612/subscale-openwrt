// Measure one iperf3 direction, including daemon CPU and peak sender memory.

package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

const benchPort = "5201"

type benchResult struct {
	bytes, retransmits      int64
	seconds, cpuWindow      float64
	senderCPU, receiverCPU  float64
	rssAnon, vmHWM, threads int64
}

func (r benchResult) megabytesPerSecond() float64 { return float64(r.bytes) / r.seconds / 1e6 }
func (r benchResult) gibibytes() float64          { return float64(r.bytes) / (1 << 30) }

func (s benchSettings) transfer(ctx context.Context, src, dst *node, address string) (benchResult, error) {
	var result benchResult
	if err := tunBulkDirect(ctx, src, address); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.seconds)*time.Second+15*time.Second)
	defer cancel()
	server := sys.InNetns(ctx, dst.netns(), "iperf3", "-s", "-1", "-B", address, "-p", benchPort)
	server.Stderr = os.Stderr
	if err := server.Start(); err != nil {
		return result, fmt.Errorf("start iperf3 server: %w", err)
	}
	defer stopProcess(server)
	if err := waitBenchListener(ctx, dst, server.Process.Pid); err != nil {
		return result, err
	}
	// Linux resets VmHWM to current RSS on a write of 5, so each direction
	// measures its own peak even when this sender was just the receiver.
	if err := os.WriteFile(src.procDir()+"/clear_refs", []byte("5\n"), 0); err != nil {
		return result, fmt.Errorf("reset sender VmHWM: %w", err)
	}
	if err := result.sampleSender(src); err != nil {
		return result, err
	}
	var stdout, stderr bytes.Buffer
	client := sys.InNetns(ctx, src.netns(), "iperf3", "-c", address, "-p", benchPort, "-J", "-t", strconv.Itoa(s.seconds))
	client.Stdout, client.Stderr = &stdout, &stderr
	before, err := benchCPUTicks(src, dst)
	if err != nil {
		return result, err
	}
	start := time.Now()
	if err := result.measureClient(client, src); err != nil {
		return result, fmt.Errorf("iperf3 client: %w: %s%s", err, stderr.String(), stdout.String())
	}
	result.cpuWindow = time.Since(start).Seconds()
	after, err := benchCPUTicks(src, dst)
	if err != nil {
		return result, err
	}
	if err := result.sampleSender(src); err != nil {
		return result, err
	}
	result.senderCPU = float64(after[0]-before[0]) / float64(s.hz)
	result.receiverCPU = float64(after[1]-before[1]) / float64(s.hz)
	err = result.readIperf(stdout.Bytes())
	return result, err
}

func waitBenchListener(ctx context.Context, dst *node, pid int) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		if sys.Exited(pid) {
			return false, errors.New("server exited")
		}
		out, err := sys.InNetns(ctx, dst.netns(), "ss", "-Hltn", "sport", "=", ":"+benchPort).CombinedOutput()
		if err != nil {
			return false, fmt.Errorf("ss: %w: %s", err, out)
		}
		return len(out) > 0, nil
	})
	if err != nil {
		return fmt.Errorf("wait for iperf3 listener: %w", err)
	}
	return nil
}

func benchCPUTicks(src, dst *node) (ticks [2]uint64, err error) {
	for i, n := range []*node{src, dst} {
		cpu, err := n.cpuTicks()
		if err != nil {
			return ticks, err
		}
		ticks[i] = cpu.user + cpu.system
	}
	return ticks, nil
}

func (r *benchResult) measureClient(cmd *exec.Cmd, sender *node) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-tick.C:
			if err := r.sampleSender(sender); err != nil {
				_ = cmd.Process.Kill()
				return errors.Join(err, <-done)
			}
		}
	}
}

func (r *benchResult) sampleSender(sender *node) error {
	path := sender.procDir() + "/status"
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	status := string(data)
	usage, err := memory.ParseStatus(status)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	_, threads, _ := strings.Cut(status, "\nThreads:")
	threads, _, _ = strings.Cut(threads, "\n")
	count, err := strconv.ParseInt(strings.TrimSpace(threads), 10, 64)
	if err != nil {
		return fmt.Errorf("read Threads in %s: %w", path, err)
	}
	r.rssAnon = max(r.rssAnon, usage.RSSAnon)
	r.vmHWM = max(r.vmHWM, usage.VMHWM)
	r.threads = max(r.threads, count)
	return nil
}

func (r *benchResult) readIperf(data []byte) error {
	var report struct {
		Error string
		End   struct {
			Received struct {
				Bytes   int64
				Seconds float64
			} `json:"sum_received"`
			Sent struct {
				Retransmits *int64
			} `json:"sum_sent"`
		}
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return fmt.Errorf("decode iperf3 result: %w", err)
	}
	if report.Error != "" {
		return errors.New(report.Error)
	}
	recv, sent := report.End.Received, report.End.Sent
	if recv.Bytes <= 0 || recv.Seconds <= 0 || sent.Retransmits == nil {
		return errors.New("iperf3 result lacks received throughput or sender retransmits")
	}
	r.bytes, r.seconds, r.retransmits = recv.Bytes, recv.Seconds, *sent.Retransmits
	return nil
}
