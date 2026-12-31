// Package oracle compares SSH policy and environment decisions with pinned tailssh functions.
package oracle

import (
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/ssh/tailssh"
	"tailscale.com/tailcfg"
)

const (
	fieldPair     fieldName = "pair"
	fieldPatterns fieldName = "patterns"
)

func sshPolicyFields(r *rand.Rand) fields {
	names := []string{"alice", "root", "nobody", "missing", "alias", "rootname", "1000"}
	input := tailssh.OracleSSHPolicyInput{
		Node: []string{"node-a", "node-b", ""}[r.Intn(3)], NodeIP: []string{"100.64.0.1", "fd7a:115c:a1e0::1"}[r.Intn(2)],
		Login: []string{"alice@example.com", "bob@example.com", ""}[r.Intn(3)], SSHUser: names[r.Intn(len(names))],
		Now: time.Date(2026, 11, 1, 12, 0, 0, r.Intn(3), time.UTC),
		Users: map[string]struct {
			Username string
			UID      string
		}{"alice": {"alice", "1000"}, "root": {"root", "0"}, "alias": {"alias", "00"}, "rootname": {"root", "2000"},
			"1000": {"alice", "1000"}, "nobody": {"nobody", "65534"}},
	}
	p := &tailcfg.SSHPolicy{}
	for range r.Intn(10) {
		if oneIn(r, 12) {
			p.Rules = append(p.Rules, nil)
			continue
		}
		rule := &tailcfg.SSHRule{}
		for range r.Intn(5) {
			principal := &tailcfg.SSHPrincipal{}
			switch r.Intn(6) {
			case 0:
				principal.Any = true
			case 1:
				principal.Node = tailcfg.StableNodeID(input.Node)
			case 2:
				principal.NodeIP = input.NodeIP
			case 3:
				principal.UserLogin = input.Login
			case 4:
				principal.Node = "unmatched"
				principal.NodeIP = "100.64.99.99"
				principal.UserLogin = "absent@example.com"
			case 5:
				principal = nil
			}
			rule.Principals = append(rule.Principals, principal)
		}
		if !oneIn(r, 3) {
			rule.SSHUsers = map[string]string{}
			for range 1 + r.Intn(4) {
				k := names[r.Intn(len(names))]
				if oneIn(r, 3) {
					k = "*"
				}
				rule.SSHUsers[k] = []string{"=", "root", "alice", "", "local-user"}[r.Intn(5)]
			}
		}
		if oneIn(r, 3) {
			expires := input.Now.Add(time.Duration(r.Intn(5) - 2))
			rule.RuleExpires = &expires
		}
		if !oneIn(r, 10) {
			a := &tailcfg.SSHAction{
				Accept:                    oneIn(r, 3),
				Reject:                    oneIn(r, 5),
				AllowAgentForwarding:      oneIn(r, 2),
				AllowLocalPortForwarding:  oneIn(r, 2),
				AllowRemotePortForwarding: oneIn(r, 2),
			}
			if oneIn(r, 2) {
				a.SessionDuration = time.Duration(r.Intn(7200)) * time.Second
			}
			if oneIn(r, 2) {
				a.Message = "policy says: café <hello>"
			}
			if oneIn(r, 3) {
				a.HoldAndDelegate = "https://control.test/check?src=$SRC_NODE_IP&user=$SSH_USER&local=$LOCAL_USER"
			}
			if oneIn(r, 3) {
				a.Recorders = []netip.AddrPort{netip.MustParseAddrPort("100.64.2.3:80"), netip.MustParseAddrPort("[fd7a:115c:a1e0::2]:1234")}
				a.OnRecordingFailure = &tailcfg.SSHRecorderFailureAction{RejectSessionWithMessage: "recording required",
					TerminateSessionWithMessage: "recording stopped", NotifyURL: "https://control.test/notify"}
			}
			rule.Action = a
		}
		switch r.Intn(3) {
		case 0:
			rule.AcceptEnv = []string{}
		case 1:
			rule.AcceptEnv = []string{"LANG", "LC_*", "CUSTOM?"}
		}
		p.Rules = append(p.Rules, rule)
	}
	input.Policy = p
	raw, err := json.Marshal(input)
	if err != nil {
		panic(err)
	}
	return encoded(raw)
}
func sshPolicyReference(f fields) fields {
	raw, err := tailssh.OracleSSHPolicy(unhex(f.get(fieldHex)))
	if err != nil {
		panic(err)
	}
	return encoded(raw)
}
func sshEnvFields(r *rand.Rand) fields {
	names := []string{"LANG", "LC_CTYPE", "CUSTOM_1", "LD_PRELOAD", "ld_library_path", "DyLd_inject", "GOTRACEBACK", "GCONV_PATH",
		"LOCPATH", "NLSPATH", "HOSTALIASES", "RES_OPTIONS", "GLIBC_TUNABLES", "bad,name", "bad=name", "with space", "with\x00nul", "",
		"-safe", strings.Repeat("A", 256), strings.Repeat("A", 257)}
	name := names[r.Intn(len(names))]
	pair := name + "=" + []string{"hello", "a=b", "nul\x00byte", "café"}[r.Intn(4)]
	if oneIn(r, 8) {
		pair = name
	}
	var patterns []string
	for range r.Intn(6) {
		switch r.Intn(7) {
		case 0:
			patterns = append(patterns, "*")
		case 1:
			patterns = append(patterns, "L?_*", "LC_*", "*safe")
		case 2:
			patterns = append(patterns, name)
		case 3:
			patterns = append(patterns, "?*?*?*?*?*?*?*?")
		case 4:
			patterns = append(patterns, "**A**?*")
		case 5:
			patterns = append(patterns, "LANG\x00extra")
		default:
			patterns = append(patterns, strings.Repeat("*a", 20)+"b")
		}
	}
	b, err := json.Marshal(patterns)
	if err != nil {
		panic(err)
	}
	return fields{values: fieldValues{fieldPatterns: hex.EncodeToString(b), fieldPair: hex.EncodeToString([]byte(pair))}}
}
func sshEnvReference(f fields) fields {
	var patterns []string
	if err := json.Unmarshal(unhex(f.get(fieldPatterns)), &patterns); err != nil {
		panic(err)
	}
	ok, err := tailssh.OracleSSHEnv(patterns, string(unhex(f.get(fieldPair))))
	if err != nil {
		return fail("invalid")
	}
	b := byte(0)
	if ok {
		b = 1
	}
	return encoded([]byte{b})
}
func init() {
	registerOp(oracleOp{
		name:        "ssh_policy_eval",
		requestKeys: []fieldName{fieldHex},
		generate:    sshPolicyFields,
		reference:   sshPolicyReference,
	})
	registerOp(oracleOp{
		name:        "ssh_env_accept",
		requestKeys: []fieldName{fieldPair, fieldPatterns},
		generate:    sshEnvFields,
		reference:   sshEnvReference,
	})
}
