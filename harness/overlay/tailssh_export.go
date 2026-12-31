// Test-only entry points call the pinned tailssh policy and environment evaluators.
package tailssh

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os/user"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"time"
)

type OracleSSHPolicyInput struct {
	Policy  *tailcfg.SSHPolicy `json:"policy"`
	Node    string             `json:"node"`
	NodeIP  string             `json:"nodeIP"`
	Login   string             `json:"login"`
	SSHUser string             `json:"sshUser"`
	Now     time.Time          `json:"now"`
	Users   map[string]struct {
		Username string
		UID      string
	} `json:"users"`
}

func OracleSSHPolicy(raw []byte) ([]byte, error) {
	var in OracleSSHPolicyInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	c := &conn{srv: &server{timeNow: func() time.Time { return in.Now }, logf: logger.Discard}, info: &sshConnInfo{
		sshUser: in.SSHUser, src: netip.AddrPortFrom(netip.MustParseAddr(in.NodeIP), 1234),
		node: (&tailcfg.Node{StableID: tailcfg.StableNodeID(in.Node)}).View(), uprof: tailcfg.UserProfile{LoginName: in.Login},
	}}
	lookup := func(name string) (*userMeta, error) {
		u, ok := in.Users[name]
		if !ok {
			return nil, errors.New("no user")
		}
		return &userMeta{User: user.User{Username: u.Username, Uid: u.UID}}, nil
	}
	if in.Policy == nil {
		in.Policy = &tailcfg.SSHPolicy{}
	}
	a, local, env, rule, result := c.evalSSHPolicyWithUserLookup(in.Policy, lookup)
	index := -1
	for i, r := range in.Policy.Rules {
		if r != nil && r == rule {
			index = i
			break
		}
	}
	var expires *time.Time
	if rule != nil {
		expires = rule.RuleExpires
	}
	return json.Marshal(struct {
		Result    string             `json:"result"`
		LocalUser string             `json:"localUser"`
		Action    *tailcfg.SSHAction `json:"action"`
		AcceptEnv []string           `json:"acceptEnv"`
		Rule      int                `json:"rule"`
		Expires   *time.Time         `json:"expires"`
	}{string(result), local, a, env, index, expires})
}
func OracleSSHEnv(patterns []string, pair string) (bool, error) {
	out, err := filterEnv(patterns, []string{pair})
	return len(out) > 0, err
}
