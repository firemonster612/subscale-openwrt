// Add only the missing Noise-authenticated SSH action route to testcontrol.
package testcontrol

import "net/http"

func (s *Server) SetSSHActionHandler(handler http.HandlerFunc) {
	s.initMuxOnce.Do(s.initMux)
	s.mux.HandleFunc("/machine/ssh/action/", func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(peerMachinePublicContextKey{}) == nil || r.Method != "GET" {
			http.Error(w, "Noise GET required", http.StatusForbidden)
			return
		}
		handler(w, r)
	})
}
