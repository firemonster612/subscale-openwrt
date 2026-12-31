// Encode generated map responses as the stream the netmap_apply op reads: framed JSON
// with shuffled object keys, equal variations of node fields, an unknown subtree now and
// then, and a corrupt last frame.

package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"

	"tailscale.com/tailcfg"
)

func encodeNetmapResponses(r *rand.Rand, responses []*tailcfg.MapResponse) fields {
	corrupt := oneIn(r, 6)
	var wire []byte
	for i, response := range responses {
		b, err := json.Marshal(response)
		if err != nil {
			return fields{generateErr: fmt.Errorf("marshal map response %d: %w", i, err)}
		}
		// Pointer fields exercise both explicit null and omission on the wire.
		b, err = varyNodeEncoding(r, b)
		if err != nil {
			return fields{generateErr: fmt.Errorf("re-encode map response %d: %w", i, err)}
		}
		// Deferred fields and a large unknown subtree must be skipped without
		// storing them. Its string exceeds the C tokenizer's scratch capacity.
		if oneIn(r, 4) {
			future := `,"Future":{"nested":[{"ignored":"` + strings.Repeat("x", 3000) + `"}]}`
			deferred := `,"PacketFilter":[],"SSHPolicy":{},"CapMap":{},"TKAInfo":{},"Debug":{},"ControlDialPlan":{}}`
			b = append(b[:len(b)-1], future+deferred...)
		}
		if corrupt && i == len(responses)-1 {
			// Invalid JSON has no summary. Both adapters normalize any decode
			// failure to "invalid", so only error-ness is compared.
			b = append(b, '!')
		}
		wire = appendFrame(wire, b)
	}
	f := encoded(wire)
	if !corrupt && oneIn(r, 10) {
		// C-only budget case: even the first self node cannot fit in 64 bytes.
		// The reference returns the expected capacity error without calling Go.
		f.set(fieldMem, "00000040")
	}
	return f
}

// Emit objects directly: json.Marshal sorts map keys and hides order differences.
func netmapReencode(r *rand.Rand, value any) ([]byte, error) {
	var out bytes.Buffer
	var write func(any) error
	write = func(value any) error {
		switch v := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
			out.WriteByte('{')
			for i, key := range keys {
				if i != 0 {
					out.WriteByte(',')
				}
				b, _ := json.Marshal(key)
				out.Write(b)
				out.WriteByte(':')
				if err := write(v[key]); err != nil {
					return err
				}
			}
			out.WriteByte('}')
		case []any:
			out.WriteByte('[')
			for i, item := range v {
				if i != 0 {
					out.WriteByte(',')
				}
				if err := write(item); err != nil {
					return err
				}
			}
			out.WriteByte(']')
		default:
			b, err := json.Marshal(value)
			if err != nil {
				return err
			}
			out.Write(b)
		}
		return nil
	}
	if err := write(value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// varyNodeEncoding re-encodes one response with semantically equal variations of its
// nodes' empty lists, zero Sharer, and Online and LastSeen.
func varyNodeEncoding(r *rand.Rand, b []byte) ([]byte, error) {
	// Vary semantically equal encodings independently in each response.
	var object map[string]any
	if err := json.Unmarshal(b, &object); err != nil {
		return nil, err
	}
	nodes := []any{object["Node"]}
	for _, field := range []string{"Peers", "PeersChanged", "PeersChangedPatch"} {
		if list, ok := object[field].([]any); ok {
			nodes = append(nodes, list...)
		}
	}
	for _, node := range nodes {
		if node, ok := node.(map[string]any); ok {
			for _, field := range []string{"Tags", "PrimaryRoutes"} {
				list, _ := node[field].([]any)
				if len(list) == 0 {
					switch r.Intn(3) {
					case 0:
						delete(node, field)
					case 1:
						node[field] = nil
					case 2:
						node[field] = []any{}
					}
				}
			}
			if v := node["Sharer"]; v == nil || v == float64(0) {
				if oneIn(r, 2) {
					delete(node, "Sharer")
				} else {
					node["Sharer"] = 0
				}
			}
			if oneIn(r, 2) {
				continue
			}
			for _, field := range []string{"Online", "LastSeen"} {
				switch r.Intn(3) {
				case 0:
					delete(node, field)
				case 1:
					node[field] = nil
				}
			}
		}
	}
	return netmapReencode(r, object)
}
