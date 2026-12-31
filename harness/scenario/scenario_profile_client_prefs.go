// Check desktop preferences over LocalAPI and through a daemon restart.

package scenario

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func init() {
	register(scenarioDef{name: "profile-client-prefs", nodes: 2, run: idleRun(profileClientPrefs),
		prepareNode: prepareProfilePrefs, line: rawLine})
}

var serviceLastUsed = regexp.MustCompile(`"LastUsed":"([^"]+(Z|[+-][0-9]{2}:[0-9]{2}))"`)

func prepareProfilePrefs(_ *scenarioRun, n *node) error {
	n.env = append(n.env, "TZ=Asia/Kathmandu")
	if n.index == 0 {
		return nil
	}
	root := filepath.Join(n.dir, "Tailscale")
	n.daemonArgs = []string{"--statedir=", "--state=" + filepath.Join(root, "state")}
	return os.Mkdir(root, 0o700)
}

func profilePrefRequest(r scenarioRun, n *node, method, path, request string, want int) error {
	status, body, err := n.localAPIRequest(r.ctx, method, "/localapi/v0/"+path, request)
	if err != nil {
		return err
	}
	for _, match := range serviceLastUsed.FindAllStringSubmatch(body, -1) {
		when, err := time.Parse(time.RFC3339Nano, match[1])
		if err != nil || time.Since(when) > time.Minute || time.Until(when) > time.Second {
			return fmt.Errorf("invalid service preference time %q", match[1])
		}
	}
	body = serviceLastUsed.ReplaceAllString(body, `"LastUsed":"<time>$2"`)
	r.record("profile-client-prefs", localAPIStatus{Method: method, Path: path, Status: status, Body: body})
	if status != want {
		return fmt.Errorf("%s %s: got %d, want %d", method, path, status, want)
	}
	if want == 200 && !json.Valid([]byte(body)) {
		return fmt.Errorf("%s %s: invalid JSON response", method, path)
	}
	return nil
}

func profileClientPrefs(r scenarioRun) error {
	const pins = "pins"
	const services = "prefs/service-clients"
	for _, n := range r.nodes {
		for _, path := range []string{pins, services} {
			if err := profilePrefRequest(r, n, "GET", path, "", 200); err != nil {
				return err
			}
			if err := profilePrefRequest(r, n, "PUT", path, "{}", 405); err != nil {
				return err
			}
		}
		if err := profilePrefRequest(r, n, "POST", pins, "{}", 500); err != nil {
			return err
		}
		if err := profilePrefRequest(r, n, "POST", services, `{"Key":"svc:db:5432"}`, 500); err != nil {
			return err
		}
		if out, stderr, code, err := n.cli(r.ctx, n.upArgs(r.t.url, 20*time.Second)...); err != nil || code != 0 {
			return fmt.Errorf("up: %d %s%s %v", code, out, stderr, err)
		}
		if err := observeProfileStoreCreation(r, n); err != nil {
			return err
		}
		for _, step := range []struct {
			path, request string
			code          int
		}{
			{pins,
				`{"Pins":{"Devices":[{"ID":"n2"},{"ID":"n1"}],"ExitNodes":[],"Services":[{"Name":"svc:web"}]},` +
					`"DevicesSet":true,"ExitNodesSet":true,"ServicesSet":true}`, 200},
			{pins, `{"Pins":{"Devices":[]},"DevicesSet":true,"ExitNodesSet":true}`, 200},
			{services, `{}`, 400},
			{services, `{"Key":"svc:web:80","Client":"browser"}`, 200},
			{services, `{"Key":"svc:db:5432","Username":"u&n","Client":"psql"}`, 200},
			{services, `{"Key":"svc:db:5432","DatabaseName":"db"}`, 200},
		} {
			if err := profilePrefRequest(r, n, "POST", step.path, step.request, step.code); err != nil {
				return err
			}
		}
		if err := n.restart(r.ctx, n.impl); err != nil {
			return err
		}
		if err := checkProfilePrefSwitch(r, n); err != nil {
			return err
		}
		if err := checkStoredProfileShape(r, n); err != nil {
			return err
		}
		if err := checkOpenProfileStores(r, n); err != nil {
			return err
		}
		if err := checkLargeProfilePrefs(r, n); err != nil {
			return err
		}
		if err := checkNonstandardProfileRoot(r, n); err != nil {
			return err
		}
		if err := checkRelativeProfileStores(r, n); err != nil {
			return err
		}
	}
	return nil
}

var profilePrefStoreKeys = [...]string{"favorites", "service-client-prefs"}

func profilePrefStorePaths(r scenarioRun, n *node) ([2]string, error) {
	var paths [2]string
	profiles, err := profileList(r.ctx, n)
	if err != nil || len(profiles) != 1 {
		return paths, fmt.Errorf("list profiles: got %d, want 1: %v", len(profiles), err)
	}
	root := n.dir
	if n.index != 0 {
		root = filepath.Join(root, "Tailscale")
	}
	for i, key := range profilePrefStoreKeys {
		paths[i] = filepath.Join(root, "profile-data", string(profiles[0].ID), key, fmt.Sprintf("%x", key))
	}
	return paths, nil
}

func observeProfileStoreCreation(r scenarioRun, n *node) error {
	paths, err := profilePrefStorePaths(r, n)
	if err != nil {
		return err
	}
	for i, path := range paths {
		info, err := os.Stat(path)
		mode := "missing"
		if err == nil {
			mode = fmt.Sprintf("%04o", info.Mode().Perm())
		} else if !os.IsNotExist(err) {
			return err
		}
		r.record("profile-store-on-activation", profilePrefStoreKeys[i]+" "+mode)
	}
	return nil
}

func checkOpenProfileStores(r scenarioRun, n *node) error {
	paths, err := profilePrefStorePaths(r, n)
	if err != nil {
		return err
	}
	for _, path := range paths {
		replacement := path + ".replacement"
		if err := os.WriteFile(replacement, []byte("invalid JSON"), 0o600); err != nil {
			return err
		}
		if err := os.Rename(replacement, path); err != nil {
			return err
		}
	}
	if err := getProfilePrefs(r, n); err != nil {
		return err
	}
	return writeSampleProfilePrefs(r, n)
}

func checkLargeProfilePrefs(r scenarioRun, n *node) error {
	var devices []string
	for i := range 1000 {
		devices = append(devices, fmt.Sprintf(`{"ID":"node%032d"}`, i))
	}
	pins := `"Devices":[` + strings.Join(devices, ",") + `]`
	database := `"DatabaseName":"` + strings.Repeat("x", 40<<10) + `"`
	steps := []struct{ path, request, want string }{
		{"pins", `{"DevicesSet":true,"Pins":{` + pins + `}}`, pins},
		{"prefs/service-clients", `{"Key":"svc:db:5432",` + database + `}`, database},
	}
	for _, method := range []string{"POST", "GET"} {
		for _, step := range steps {
			request := ""
			if method == "POST" {
				request = step.request
			}
			status, body, err := n.localAPIRequest(r.ctx, method, "/localapi/v0/"+step.path, request)
			if err != nil {
				return err
			}
			if status != 200 || !json.Valid([]byte(body)) || !strings.Contains(body, step.want) {
				return fail("large profile document: %s %s got %d with %d response bytes", method, step.path, status, len(body))
			}
		}
		if method == "POST" {
			if err := n.restart(r.ctx, n.impl); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkStoredProfileShape(r scenarioRun, n *node) error {
	paths, err := profilePrefStorePaths(r, n)
	if err != nil {
		return err
	}
	for _, documents := range [][2]string{
		{"null", "null"},
		{
			`{"Unknown":1,"Devices":[{"ID":"n1","Unknown":true},null],"Services":[],"ExitNodes":null}`,
			`{"svc:web:80":null,"svc:db:5432":{"DatabaseName":"db","Username":"","Extra":1,"Client":"psql"}}`,
		},
	} {
		n.stop()
		for i, path := range paths {
			store, err := json.Marshal(map[string][]byte{profilePrefStoreKeys[i]: []byte(documents[i])})
			if err != nil {
				return err
			}
			if err := os.WriteFile(path, store, 0o600); err != nil {
				return err
			}
		}
		if err := n.start(r.ctx, n.impl); err != nil {
			return err
		}
		if err := getProfilePrefs(r, n); err != nil {
			return err
		}
	}
	return nil
}

func checkNonstandardProfileRoot(r scenarioRun, n *node) error {
	root := filepath.Join(n.dir, "data")
	if err := os.Mkdir(root, 0o700); err != nil {
		return err
	}
	if err := startVolatileProfilePrefs(r, n, filepath.Join(root, "node.state")); err != nil {
		return err
	}
	for _, key := range profilePrefStoreKeys {
		files, err := filepath.Glob(filepath.Join(root, "profile-data", "*", key, "*"))
		if err != nil {
			return err
		}
		if len(files) != 0 {
			return fail("nonstandard state path created a %s profile store", key)
		}
	}
	return nil
}

func startVolatileProfilePrefs(r scenarioRun, n *node, state string) error {
	n.daemonArgs = []string{"--statedir=", "--state=" + state}
	if err := n.restart(r.ctx, n.impl); err != nil {
		return err
	}
	if out, stderr, code, err := n.cli(r.ctx, n.upArgs(r.t.url, 20*time.Second)...); err != nil || code != 0 {
		return fmt.Errorf("up with state %q: %d %s%s %v", state, code, out, stderr, err)
	}
	return writeSampleProfilePrefs(r, n)
}

func writeSampleProfilePrefs(r scenarioRun, n *node) error {
	if err := profilePrefRequest(r, n, "POST", "pins", `{"Pins":{"Devices":[{"ID":"n1"}]},"DevicesSet":true}`, 200); err != nil {
		return err
	}
	return profilePrefRequest(r, n, "POST", "prefs/service-clients", `{"Key":"svc:db:5432","Client":"psql"}`, 200)
}

func checkRelativeProfileStores(r scenarioRun, n *node) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	state, err := filepath.Rel(cwd, filepath.Join(n.dir, "relative.state"))
	if err != nil {
		return err
	}
	if err := startVolatileProfilePrefs(r, n, state); err != nil {
		return err
	}
	if err := checkProfilePrefSwitch(r, n); err != nil {
		return err
	}
	if err := writeSampleProfilePrefs(r, n); err != nil {
		return err
	}
	if err := n.restart(r.ctx, n.impl); err != nil {
		return err
	}
	return getProfilePrefs(r, n)
}

func getProfilePrefs(r scenarioRun, n *node) error {
	for _, path := range []string{"pins", "prefs/service-clients"} {
		if err := profilePrefRequest(r, n, "GET", path, "", 200); err != nil {
			return err
		}
	}
	return nil
}

func checkProfilePrefSwitch(r scenarioRun, n *node) error {
	profiles, err := profileList(r.ctx, n)
	if err != nil || len(profiles) != 1 {
		return fmt.Errorf("list profiles: got %d, want 1: %v", len(profiles), err)
	}
	for _, step := range []struct {
		method, path string
		code         int
	}{
		{"PUT", "/localapi/v0/profiles/", 201},
		{"POST", "/localapi/v0/profiles/" + string(profiles[0].ID), 204},
	} {
		code, body, err := n.localAPIRequest(r.ctx, step.method, step.path, "")
		if err != nil || code != step.code {
			return fmt.Errorf("%s profile: %d %s %v", step.method, code, body, err)
		}
		if err := getProfilePrefs(r, n); err != nil {
			return err
		}
	}
	return nil
}
