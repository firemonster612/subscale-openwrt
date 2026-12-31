// Compare diagnostics through CLI and LocalAPI without comparing changing measurements.

package scenario

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"subscale/harness/sys"
	"time"
)

func init() { register(scenarioDef{name: "metrics-netcheck", nodes: 1, run: bodyRun(metricsNetcheck)}) }

func metricStructure(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			out = append(out, line)
			continue
		}
		if line == "" || line[0] == '#' {
			continue
		}
		at := strings.LastIndexByte(line, ' ')
		if at > 0 {
			out = append(out, line[:at])
		}
	}
	sort.Strings(out)
	return out
}

// recordClientMetrics compares the selected series at the LocalAPI boundary.
func recordClientMetrics(r scenarioRun, n *node, label string, match func(string) bool) error {
	code, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/metrics", "")
	if err != nil || code != 200 {
		return fmt.Errorf("%s: %d %s %v", label, code, body, err)
	}
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			if match(strings.Fields(line)[2]) {
				lines = append(lines, line)
			}
			continue
		}
		sample, _, ok := strings.Cut(line, " ")
		name, _, _ := strings.Cut(sample, "{")
		if ok && match(name) {
			lines = append(lines, line)
		}
	}
	sort.Strings(lines)
	r.record(label, lines)
	return nil
}

func internalMetricStructure(body string) []string {
	var lines []string
	for _, line := range metricStructure(body) {
		name := strings.Fields(line)[0]
		if strings.HasPrefix(line, "# TYPE ") {
			name = strings.Fields(line)[2]
		}
		if !referenceOnlyMetric(name) {
			lines = append(lines, line)
		}
	}
	return lines
}

// These metrics have no producer in Subscale. See docs/parity/diagnostics.md.
func referenceOnlyMetric(name string) bool {
	for _, prefix := range []string{"conn25_map_dns_response_", "controlclient_auto_status_queue",
		"dnscache_derp_fallback_", "dnscache_disk_fallback_", "magicsock_disco_recv_bpf_",
		"magicsock_udp_lifetime_", "profiles_migration", "runtimemetrics_memory_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	switch name {
	case "dns_query_fwd_error_name", "dns_query_local_error_closed",
		"issue_869_workaround", "localbackend_watch_ipn_bus_behind_blocked", "netcheck_https_measure",
		"ssh_local_port_forward_requests", "ssh_remote_port_forward_requests", "ssh_sftp_sessions",
		"tsdial_linkchange_closes", "dns_manager_linux_mode_network_manager":
		return true
	}
	return false
}

func metricsEvery(r scenarioRun, n *node) error {
	if err := incrementalMap(r, n); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	cmd := n.cliCommand(ctx, 0, "netcheck", "--format=json-line", "--every=10ms")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdout)
	var avoided []bool
	for len(avoided) < 2 && scanner.Scan() {
		var report struct {
			PreferredDERP int
			RegionLatency map[string]int
		}
		if json.Unmarshal(scanner.Bytes(), &report) != nil || report.PreferredDERP != 1 {
			cancel()
			_ = cmd.Wait()
			return fmt.Errorf("invalid incremental report: %s", scanner.Bytes())
		}
		avoided = append(avoided, report.RegionLatency["2"] == 0)
	}
	cancel()
	_ = cmd.Wait()
	if len(avoided) != 2 || avoided[0] || !avoided[1] {
		return fmt.Errorf("incremental reports: got avoid observations %v, want [false true]", avoided)
	}
	r.record("netcheck-every", avoided)
	return nil
}

func metricsUpload(r scenarioRun, n *node) (bool, error) {
	omitted, err := n.omits("clientmetrics")
	if err != nil {
		return false, err
	}
	const initialMetrics = `[{"name":"test_upload_counter","type":"counter","value":7},{"name":"test_upload_gauge","type":"gauge","op":"set","value":-2}]`
	for _, body := range []string{
		initialMetrics,
		`[{"name":"test_upload_counter","value":3}]`,
		`[{"name":"test_upload_bad","type":"bad"}]`,
		`[{"name":"test_upload_counter","op":"bad"}]`,
		`[{"name":"netcheck_report","type":"counter"}]`,
		`{`, `null`, `[]`,
	} {
		code, out, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/upload-client-metrics", body)
		if err != nil {
			return false, err
		}
		if omitted && code == 404 {
			r.record("clientmetrics-omitted", true)
		} else {
			r.record("upload", map[string]any{"body": body, "code": code, "response": out})
		}
		if omitted {
			break
		}
	}
	return !omitted, nil
}

func metricsWatchLive(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	cmd := n.cliCommand(ctx, 0, "debug", "metrics", "--watch")
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return err
	}
	lines := &logLines{done: make(chan struct{})}
	go lines.read(out)
	defer func() {
		cancel()
		<-lines.done
		_ = cmd.Wait()
	}()
	if !lines.waitFor(ctx, "localapi_debugmetric_requests") {
		return fmt.Errorf("metrics watch did not report the scrape counter")
	}
	const input = `[{"name":"test_upload_gauge","op":"set","value":3}]`
	code, body, err := n.localAPIRequest(ctx, "POST", "/localapi/v0/upload-client-metrics", input)
	if err != nil || code != 200 {
		return fmt.Errorf("metrics watch update: %d %s %v", code, body, err)
	}
	if !lines.waitFor(ctx, "test_upload_gauge") {
		return fmt.Errorf("metrics watch did not report the changed gauge")
	}
	for _, line := range lines.snapshot() {
		if strings.HasPrefix(line, "test_upload_gauge ") {
			r.record("metrics-watch", strings.Fields(line))
			return nil
		}
	}
	return fmt.Errorf("metrics watch did not print the gauge delta")
}

func metricsExtra(r scenarioRun, n *node) error {
	path := filepath.Join(n.dir, "metrics.prom")
	argv := append([]string{"sh", "-c", `umask 077; exec "$@"`, "sh"}, n.cliArgv("metrics", "write", path)...)
	cmd := sys.InNetns(r.ctx, n.netns(), argv...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("metrics write: %s %w", out, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm() != 0644 {
		return fmt.Errorf("metrics file mode: %v", st.Mode())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	r.record("metrics-write", metricStructure(string(body)))
	for _, args := range [][]string{
		{"metrics", "write"},
		{"metrics", "write", "one", "two"},
		{"metrics", "bad"},
		{"bugreport"},
		{"bugreport", "note & details"},
		{"bugreport", "--record"},
		{"bugreport", "one", "two"},
	} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	for _, verbose := range []bool{false, true} {
		var out, stderr string
		if verbose {
			body, log, err := netcheckWithHosts(r, n, netcheckPortalHosts, "--verbose")
			if err != nil {
				return fmt.Errorf("verbose netcheck: %s: %w", log, err)
			}
			out, stderr = string(body), log
		} else {
			body, log, code, err := n.cli(r.ctx, "netcheck")
			if err != nil || code != 0 {
				return fmt.Errorf("text netcheck: %d %s %s %v", code, body, log, err)
			}
			out = body
		}
		var fields []string
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "\t* ") && !strings.HasPrefix(line, "\t* CaptivePortal:") {
				key, _, _ := strings.Cut(line, ":")
				fields = append(fields, key)
			}
		}
		r.record("netcheck-text", fields)
		if verbose && !strings.Contains(out, "derp1,") {
			return fmt.Errorf("missing verbose region ID")
		}
		if verbose {
			if err := netcheckVerbose(r, stderr); err != nil {
				return err
			}
		}
	}
	return metricsEvery(r, n)
}
func metricsMulticastProbe(r scenarioRun, n *node) error {
	omitted, err := n.omits("clientmetrics")
	if err != nil {
		return err
	}
	tun := []string{"tstun_out_to_wg", "tstun_out_to_wg_drop", "tstun_out_to_wg_drop_filter"}
	var before []int64
	if !omitted {
		before, err = scrapeCounters(r.ctx, n, tun...)
		if err != nil {
			return err
		}
	}
	if err := sys.IP(r.ctx, "-n", n.netns(), "route", "replace", "224.0.0.0/4", "dev", "ts0"); err != nil {
		return err
	}
	cmd := sys.InNetns(r.ctx, n.netns(), "ping", "-I", "ts0", "-c", "1", "-W", "1", "224.0.0.1")
	if out, err := cmd.CombinedOutput(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return fmt.Errorf("multicast probe: %s %w", out, err)
		}
	}
	if !omitted {
		after, err := scrapeCounters(r.ctx, n, tun...)
		if err != nil {
			return err
		}
		for i, name := range tun {
			if after[i] <= before[i] {
				return fmt.Errorf("multicast probe did not increment %s", name)
			}
		}
	}

	return nil
}

func metricsNetcheck(r scenarioRun) error {
	n := r.nodes[0]
	if err := metricsMulticastProbe(r, n); err != nil {
		return err
	}
	client, err := metricsUpload(r, n)
	if err != nil {
		return err
	}
	if client {
		if err := metricsWatchLive(r, n); err != nil {
			return err
		}
	}
	for _, path := range []string{"usermetrics", "metrics"} {
		res, err := n.localAPIClient().stream(r.ctx, "POST", "/localapi/v0/"+path, nil, nil, 3*time.Second)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(res.Body)
		res.Body.Close()
		body := string(raw)
		expectedType := "text/plain"
		if path == "usermetrics" {
			expectedType = "text/plain;version=0.0.4;charset=utf-8"
		}
		if err != nil || res.StatusCode != 200 || res.Header.Get("Content-Type") != expectedType {
			return fmt.Errorf("POST %s: %d, Content-Type %q, read error %v",
				path, res.StatusCode, res.Header.Get("Content-Type"), err)
		}
		if err := os.WriteFile(filepath.Join(n.dir, path+".txt"), []byte(body), 0644); err != nil {
			return err
		}
		if path == "usermetrics" {
			r.record(path, metricStructure(body))
		} else if client {
			r.record(path, internalMetricStructure(body))
			for _, line := range []string{"profiles_count 1", "magicsock_netmap_num_peers 0",
				"magicsock_num_derp_conns 1", "netmon_link_change_timejump 0", "dns_manager_linux_mode_direct 1"} {
				if !strings.Contains(body, "\n"+line+"\n") {
					return fmt.Errorf("missing metric sample %q", line)
				}
				r.record("internal-metric-sample", line)
			}
		} else if body != "" {
			return fmt.Errorf("omitted clientmetrics produced output")
		}
	}
	for _, args := range [][]string{{"metrics", "print"}, {"netcheck", "--format=json"}, {"netcheck", "--format=json-line"}} {
		out, stderr, code, err := n.cli(r.ctx, args...)
		if err != nil || code != 0 {
			return fmt.Errorf("%v: %d %s %s %v", args, code, out, stderr, err)
		}
		if args[0] == "metrics" {
			r.record("cli-metrics", metricStructure(out))
			continue
		}
		var report map[string]json.RawMessage
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			return err
		}
		keys := make([]string, 0, len(report))
		for k := range report {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		r.record("netcheck", keys)
	}
	if err := netcheckFlags(r, n); err != nil {
		return err
	}
	if err := netcheckPortal(r); err != nil {
		return err
	}
	if err := metricsExtra(r, n); err != nil {
		return err
	}
	if err := netcheckHostname(r, n); err != nil {
		return err
	}
	if err := netcheckPortalWithSlowSTUN(r, n); err != nil {
		return err
	}
	if err := netcheckFallback(r, n); err != nil || !client {
		return err
	}
	if err := metricsSignedPeer(r, n); err != nil {
		return err
	}
	return metricsLinkChange(r, n)
}
