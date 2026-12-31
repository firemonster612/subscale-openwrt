// Add bounded identity, attribute and feature-query control routes missing from testcontrol.

package testcontrol

import (
	"encoding/json"
	"net/http"

	"tailscale.com/tailcfg"
)

func (s *Server) EnableLifecycleRoutes() {
	s.initMuxOnce.Do(s.initMux)
	s.mux.HandleFunc("/machine/id-token", func(w http.ResponseWriter, r *http.Request) {
		var req tailcfg.TokenRequest
		if r.Context().Value(peerMachinePublicContextKey{}) == nil || r.Method != "POST" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.CapVersion != tailcfg.CurrentCapabilityVersion || req.NodeKey.IsZero() {
			http.Error(w, "invalid authenticated token request", http.StatusBadRequest)
			return
		}
		if req.Audience == "denied" {
			http.Error(w, "audience denied", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(&tailcfg.TokenResponse{IDToken: "test-oidc-token"})
	})
	s.mux.HandleFunc("/machine/set-device-attr", func(w http.ResponseWriter, r *http.Request) {
		var req tailcfg.SetDeviceAttributesRequest
		if r.Context().Value(peerMachinePublicContextKey{}) == nil || r.Method != "PATCH" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.Version != tailcfg.CurrentCapabilityVersion || req.NodeKey.IsZero() {
			http.Error(w, "invalid authenticated attributes request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	s.EnableFeatureQuery(nil)
}

// EnableFeatureQuery installs the Noise endpoint. With no response configured,
// the CLI falls back to the old Funnel capability check.
func (s *Server) EnableFeatureQuery(query func(string) (*tailcfg.QueryFeatureResponse, int)) {
	s.initMuxOnce.Do(s.initMux)
	s.mux.HandleFunc("/machine/feature/query", func(w http.ResponseWriter, r *http.Request) {
		var req tailcfg.QueryFeatureRequest
		machine := r.Context().Value(peerMachinePublicContextKey{})
		if machine == nil || r.Method != http.MethodPost ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.Feature == "" || req.NodeKey.IsZero() {
			http.Error(w, "invalid authenticated feature query", http.StatusBadRequest)
			return
		}
		if n := s.Node(req.NodeKey); n == nil || n.Machine != machine {
			http.Error(w, "invalid feature query node key", http.StatusForbidden)
			return
		}
		if query == nil {
			http.Error(w, "feature query unsupported", http.StatusNotFound)
			return
		}
		res, status := query(req.Feature)
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(res)
	})
}
