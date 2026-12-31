// Pin the transcript contract independently of daemon timing and random keys.

package scenario

import "testing"

func TestNormalizeIncidentalValues(t *testing.T) {
	n := normalizer{dir: "/work/run-123", url: "http://10.99.0.1:1234", host: "box"}
	raw := `nodekey:abcd nodekey:ef01 nodekey:abcd mkey:1234 discokey:5678 /work/run-123/node0 http://10.99.0.1:1234 10.99.0.10:4567 2026-11-14T12:13:14Z 2.53ms pid=999 {\"HostName\":\"box\"} sandbox`
	want := `nodekey#1 nodekey#2 nodekey#1 machinekey#1 discokey#1 <run>/node0 <control> 10.99.0.10:<port> <time> <duration> pid=<pid> {\"HostName\":\"<host>\"} sandbox`
	if got := n.text(raw); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestStatusSelectsAndSortsPeers(t *testing.T) {
	raw := `{"BackendState":"Running","Self":{"HostName":"node0","TailscaleIPs":["100.64.0.1"],"Online":true,"LastSeen":"random"},"ExitNodeStatus":{"ID":"n2","Online":true,"TailscaleIPs":["100.64.0.2/32"]},"Peer":{"random-key-1":{"HostName":"z","TailscaleIPs":["100.64.0.3"],"Online":false},"random-key-2":{"HostName":"a","TailscaleIPs":["100.64.0.2"],"Online":true,"ExitNode":true,"ExitNodeOption":true}},"Version":"ignored"}`
	want := `{"BackendState":"Running","Self":{"HostName":"node0","TailscaleIPs":["100.64.0.1"],"Online":true,"ExitNode":false,"ExitNodeOption":false},"ExitNodeStatus":{"ID":"n2","Online":true,"TailscaleIPs":["100.64.0.2/32"]},"Peers":[{"HostName":"a","TailscaleIPs":["100.64.0.2"],"Online":true,"ExitNode":true,"ExitNodeOption":true},{"HostName":"z","TailscaleIPs":["100.64.0.3"],"Online":false,"ExitNode":false,"ExitNodeOption":false}]}`
	got, err := stableStatus(raw)
	if err != nil || got != want {
		t.Fatalf("got %s, %v; want %s", got, err, want)
	}
}

func TestPingKeepsOnlyOutcomeAndRoute(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		code int
		want string
	}{
		{"pong from node1 (100.64.0.2) via 10.99.0.11:57261 in 0s\n", 0, "pong direct"},
		{"pong from node1 (100.64.0.2) via DERP(test) in 15ms\n", 0, "pong DERP"},
		{"ping timeout", 1, "failure"},
	} {
		if got := stablePing(tc.raw, tc.code); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}
