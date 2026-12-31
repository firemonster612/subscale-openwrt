// Record raw trials and the machine settings, then summarize complete rounds.

package scenario

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"subscale/harness/sys"
)

const (
	benchMinimumRuns = 3
	benchColumns     = "round config_id configuration direction error bytes_received transfer_seconds cpu_window_seconds " +
		"MB_per_second sender_cpu_seconds receiver_cpu_seconds sender_cores receiver_cores sender_cpu_seconds_per_GiB " +
		"receiver_cpu_seconds_per_GiB sender_peak_RssAnon_KiB sender_peak_VmHWM_KiB sender_peak_threads tcp_retransmits"
)

func benchWorker(ctx context.Context, _ []string) (err error) {
	s, err := readBenchSettings(ctx)
	if err != nil {
		return err
	}
	load, oneMinute, err := benchLoad()
	if err != nil {
		return err
	}
	if oneMinute > 2 {
		fmt.Fprintf(os.Stderr, "WARNING: start load average %.2f exceeds 2. Benchmark figures are disturbed.\n", oneMinute)
	}
	cpus, err := benchCPUList(0)
	if err != nil {
		return err
	}
	meta, err := s.metadata(load, cpus)
	if err != nil {
		return err
	}
	dir := sys.RepoFile("build/bench/" + time.Now().UTC().Format("20060102T150405.000000000Z"))
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	fmt.Println("benchmark artifacts:", dir)
	fmt.Printf("start load average %s, CPUs %s\n", load, cpus)
	defer func() { err = errors.Join(err, writeBenchMetadata(dir, meta)) }()
	file, err := os.Create(filepath.Join(dir, "runs.tsv"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	raw := csv.NewWriter(file)
	raw.Comma = '\t'
	if err := raw.WriteAll([][]string{strings.Fields(benchColumns)}); err != nil {
		return err
	}
	return s.rounds(ctx, dir, raw)
}

func benchLoad() (string, float64, error) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "", 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return "", 0, fmt.Errorf("invalid /proc/loadavg: %q", raw)
	}
	oneMinute, err := strconv.ParseFloat(fields[0], 64)
	return strings.Join(fields[:3], " "), oneMinute, err
}

func (s benchSettings) metadata(load, cpus string) ([][]string, error) {
	commit := os.Getenv("SUBSCALE_GIT_COMMIT")
	if commit == "" {
		return nil, errors.New("git commit unavailable; run tools/dev make bench from a checkout")
	}
	info, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return nil, err
	}
	model := "unknown"
	for _, line := range strings.Split(string(info), "\n") {
		key, value, _ := strings.Cut(line, ":")
		if strings.TrimSpace(key) == "model name" {
			model = strings.TrimSpace(value)
			break
		}
	}
	meta := [][]string{{"setting", "value"}, {"cpus_used", cpus}, {"cpu_model", model}, {"git_commit", commit},
		{"load_start_1m_5m_15m", load}, {"clock_ticks_per_second", strconv.Itoa(s.hz)}, {"reference_daemon", sys.RefBinary("tailscaled")}}
	for _, key := range []string{"BENCH_IMPLS", "BENCH_ENV", "BENCH_RUNS", "BENCH_SECONDS", "BENCH_CPUS", "OURS_BIN", "GOMAXPROCS"} {
		meta = append(meta, []string{key, os.Getenv(key)})
	}
	return meta, nil
}

func writeBenchMetadata(dir string, meta [][]string) (err error) {
	load, _, loadErr := benchLoad()
	meta = append(meta, []string{"load_end_1m_5m_15m", load})
	file, err := os.Create(filepath.Join(dir, "metadata.tsv"))
	if err != nil {
		return errors.Join(loadErr, err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	writer := csv.NewWriter(file)
	writer.Comma = '\t'
	return errors.Join(loadErr, writer.WriteAll(meta))
}

func benchDirection(from int) string { return fmt.Sprintf("node%d→node%d", from, 1-from) }

func benchRow(round, configID int, config benchConfig, from int, a benchAttempt) []string {
	row := []string{strconv.Itoa(round), strconv.Itoa(configID), config.String(), benchDirection(from), ""}
	if a.err != nil {
		row[4] = a.err.Error()
		return append(row, make([]string, len(strings.Fields(benchColumns))-len(row))...)
	}
	number := func(n float64) string { return strconv.FormatFloat(n, 'f', 6, 64) }
	return append(row, strconv.FormatInt(a.bytes, 10), number(a.seconds), number(a.cpuWindow), number(a.megabytesPerSecond()),
		number(a.senderCPU), number(a.receiverCPU), number(a.senderCPU/a.cpuWindow), number(a.receiverCPU/a.cpuWindow),
		number(a.senderCPU/a.gibibytes()), number(a.receiverCPU/a.gibibytes()), strconv.FormatInt(a.rssAnon, 10),
		strconv.FormatInt(a.vmHWM, 10), strconv.FormatInt(a.threads, 10), strconv.FormatInt(a.retransmits, 10))
}

func printBenchTable(configs []benchConfig, samples [][2][]benchResult) error {
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "Configuration\tDirection\tGood runs\tMB/s median [min, max]\tSend cores\tRecv cores\tSend CPU s/GiB\tRecv CPU s/GiB\tPeak RssAnon KiB")
	var short []string
	for i, config := range configs {
		if good := len(samples[i][0]); good < benchMinimumRuns {
			short = append(short, fmt.Sprintf("%s (%d)", config, good))
		}
		for from, rows := range samples[i] {
			fmt.Fprintf(table, "%s\t%s\t%d\t%s\n", config, benchDirection(from), len(rows), summarizeBench(rows))
		}
	}
	err := table.Flush()
	if len(short) > 0 {
		err = errors.Join(err, fmt.Errorf("fewer than %d good bidirectional runs: %s", benchMinimumRuns, strings.Join(short, ", ")))
	}
	return err
}

func summarizeBench(rows []benchResult) string {
	if len(rows) == 0 {
		return "-\t-\t-\t-\t-\t-"
	}
	rates := make([]float64, 0, len(rows))
	sendCores, recvCores := make([]float64, 0, len(rows)), make([]float64, 0, len(rows))
	sendCost, recvCost := make([]float64, 0, len(rows)), make([]float64, 0, len(rows))
	var peak int64
	for _, row := range rows {
		rates = append(rates, row.megabytesPerSecond())
		sendCores = append(sendCores, row.senderCPU/row.cpuWindow)
		recvCores = append(recvCores, row.receiverCPU/row.cpuWindow)
		sendCost = append(sendCost, row.senderCPU/row.gibibytes())
		recvCost = append(recvCost, row.receiverCPU/row.gibibytes())
		peak = max(peak, row.rssAnon)
	}
	rate := benchMedian(rates)
	return fmt.Sprintf("%.2f [%.2f, %.2f]\t%.3f\t%.3f\t%.3f\t%.3f\t%d", rate, rates[0], rates[len(rates)-1],
		benchMedian(sendCores), benchMedian(recvCores), benchMedian(sendCost), benchMedian(recvCost), peak)
}

func benchMedian(values []float64) float64 {
	slices.Sort(values)
	n := len(values)
	return (values[(n-1)/2] + values[n/2]) / 2
}
