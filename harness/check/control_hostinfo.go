// Build a large Hostinfo for registration and updates that
// cross many Noise and TLS records.

package check

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"reflect"

	"tailscale.com/tailcfg"
)

// This list crosses multiple control records and fits the netmap metadata budget.
const controlHostinfoRoutes = 768

// writeLargeRouteHostinfo replaces the routes in the reference's Hostinfo and writes the test input.
func writeLargeRouteHostinfo(path string, registration captured[tailcfg.RegisterRequest]) (captured[*tailcfg.Hostinfo], error) {
	var out captured[*tailcfg.Hostinfo]
	fields, ok := registration.wire["Hostinfo"].(map[string]any)
	if !ok {
		return out, fmt.Errorf("reference registration has no Hostinfo")
	}
	out.wire = maps.Clone(fields)
	routes := make([]any, controlHostinfoRoutes)
	for i := range routes {
		routes[i] = fmt.Sprintf("ffff:ffff:ffff:ffff:ffff:ffff:ffff:%x/128", i)
	}
	out.wire["RoutableIPs"] = routes
	data, err := json.Marshal(out.wire)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(data, &out.body); err != nil {
		return out, err
	}
	return out, os.WriteFile(path, data, 0600)
}

func compareRegisterHostinfo(want captured[*tailcfg.Hostinfo], got captured[tailcfg.RegisterRequest]) error {
	if !want.body.Equal(got.body.Hostinfo) || !reflect.DeepEqual(wireShape(want.wire), wireShape(got.wire["Hostinfo"])) {
		return fmt.Errorf("register Hostinfo was not preserved")
	}
	return nil
}
