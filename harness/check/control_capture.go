// Capture what testcontrol receives so reference and C client requests can be compared.

package check

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sync"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// controlCapture records every request testcontrol receives: register and map
// requests decoded into the reference's own types, and every body raw.
type controlCapture struct {
	mu        sync.Mutex
	registers []captured[tailcfg.RegisterRequest]
	maps      []captured[tailcfg.MapRequest]
	raw       []struct {
		Path string
		Body string
	}
}

// captured keeps the decoded body and the JSON members it came from.
type captured[T any] struct {
	body T
	wire map[string]any
}

func newControlCapture() *controlCapture {
	return &controlCapture{}
}

// intercept is a testcontrol MaybeRejectRequest hook that records and accepts.
// It rejects a register or map request that does not decode into its tailcfg
// type, with unknown fields counted as errors.
func (c *controlCapture) intercept(r *http.Request) (int, string, string) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return 400, "", err.Error()
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	c.mu.Lock()
	defer c.mu.Unlock()
	switch r.URL.Path {
	case "/machine/register":
		err = appendCaptured(&c.registers, b)
	case "/machine/map":
		err = appendCaptured(&c.maps, b)
	default:
		if !json.Valid(b) {
			err = fmt.Errorf("%s body is not JSON", r.URL.Path)
		}
	}
	if err != nil {
		return 400, "", err.Error()
	}
	c.raw = append(c.raw, struct {
		Path string
		Body string
	}{r.URL.Path, string(b)})
	return 0, "", ""
}

func appendCaptured[T any](list *[]captured[T], b []byte) error {
	var request captured[T]
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request.body); err != nil {
		return err
	}
	decoder = json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	if err := decoder.Decode(&request.wire); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("extra data after the request JSON object")
	}
	*list = append(*list, request)
	return nil
}

// registrations returns the register requests node sent, or all of them for a zero node.
func (c *controlCapture) registrations(node key.NodePublic) []captured[tailcfg.RegisterRequest] {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fromNode(c.registers, node, func(r *tailcfg.RegisterRequest) key.NodePublic { return r.NodeKey })
}

// mapRequests returns the map requests node sent, or all of them for a zero node.
func (c *controlCapture) mapRequests(node key.NodePublic) []captured[tailcfg.MapRequest] {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fromNode(c.maps, node, func(r *tailcfg.MapRequest) key.NodePublic { return r.NodeKey })
}

func fromNode[T any](all []captured[T], node key.NodePublic, nodeOf func(*T) key.NodePublic) []captured[T] {
	var out []captured[T]
	for _, request := range all {
		if node.IsZero() || nodeOf(&request.body) == node {
			out = append(out, request)
		}
	}
	return out
}

// firstRegistration returns the first register request captured.
func (c *controlCapture) firstRegistration() (captured[tailcfg.RegisterRequest], error) {
	all := c.registrations(key.NodePublic{})
	if len(all) == 0 {
		return captured[tailcfg.RegisterRequest]{}, fmt.Errorf("no /machine/register request captured")
	}
	return all[0], nil
}

// lastRegistration returns node's latest register request.
func (c *controlCapture) lastRegistration(node key.NodePublic) (*tailcfg.RegisterRequest, error) {
	all := c.registrations(node)
	if len(all) == 0 {
		return nil, fmt.Errorf("no /machine/register request from %s captured", node)
	}
	return &all[len(all)-1].body, nil
}

// matchMaps compares each of ours' map requests with the request of the same
// Stream/OmitPeers tuple from the node that sent registration.
func (c *controlCapture) matchMaps(ours key.NodePublic, registration captured[tailcfg.RegisterRequest]) error {
	references := c.mapRequests(registration.body.NodeKey)
	for _, got := range c.mapRequests(ours) {
		i := slices.IndexFunc(references, func(want captured[tailcfg.MapRequest]) bool {
			return want.body.Stream == got.body.Stream && want.body.OmitPeers == got.body.OmitPeers
		})
		if i < 0 {
			return fmt.Errorf("no reference map tuple matches %+v", got.body)
		}
		if err := compareControl(references[i], got, normalizeMap); err != nil {
			return err
		}
	}
	return nil
}

// save writes the raw requests, in arrival order, as an artifact.
func (c *controlCapture) save(path string) error {
	c.mu.Lock()
	data, err := json.MarshalIndent(c.raw, "", "  ")
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// controlListener lets a check drop every accepted connection, as a server restart would.
type controlListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *controlListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}
func (l *controlListener) disconnect() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		c.Close()
	}
	l.conns = nil
}

// The specified client has no endpoints yet. Compare the remaining fields strictly,
// retaining the endpoint difference as an explicit reported limitation. Keys,
// timestamps and Hostinfo differ by design; whether each was sent still counts.
var controlIgnoredFields = []string{"Endpoints", "EndpointTypes"}

// OldNodeKey stays: a missing old key must keep Go's all-zero wire spelling,
// the only spelling of the zero key that decodes.
func normalizeRegister(r tailcfg.RegisterRequest) tailcfg.RegisterRequest {
	r.NodeKey, r.NLKey = key.NodePublic{}, key.NLPublic{}
	r.Timestamp, r.Hostinfo = nil, nil
	return r
}

func normalizeMap(r tailcfg.MapRequest) tailcfg.MapRequest {
	r.NodeKey, r.DiscoKey = key.NodePublic{}, key.DiscoPublic{}
	r.Hostinfo, r.Endpoints, r.EndpointTypes = nil, nil, nil
	return r
}

// compareControl compares normalized values and the members and nulls sent on the wire.
func compareControl[T any](want, got captured[T], normalize func(T) T) error {
	w, g := normalize(want.body), normalize(got.body)
	wantFields, gotFields := controlShape(want.wire), controlShape(got.wire)
	if reflect.DeepEqual(w, g) && reflect.DeepEqual(wantFields, gotFields) {
		return nil
	}
	wb, _ := json.Marshal(w)
	gb, _ := json.Marshal(g)
	return fmt.Errorf("request fields differ\nreference: %s %v\nours:      %s %v", wb, wantFields, gb, gotFields)
}

func controlShape(wire map[string]any) any {
	fields := maps.Clone(wire)
	for _, name := range controlIgnoredFields {
		delete(fields, name)
	}
	if fields["Hostinfo"] != nil {
		fields["Hostinfo"] = true
	}
	return wireShape(fields)
}

func wireShape(value any) any {
	switch value := value.(type) {
	case map[string]any:
		fields := make(map[string]any, len(value))
		for name, field := range value {
			fields[name] = wireShape(field)
		}
		return fields
	case []any:
		elements := make([]any, len(value))
		for i, element := range value {
			elements[i] = wireShape(element)
		}
		return elements
	case nil:
		return nil
	default:
		return true
	}
}
