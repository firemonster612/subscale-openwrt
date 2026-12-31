// Supply the token and key endpoints called by the pinned OAuth and WIF clients.

package testcontrol

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

func (s *Server) EnableOAuthRoutes(authKey string) {
	s.initMuxOnce.Do(s.initMux)
	s.RequireAuthKey = authKey
	// wif.ObtainProviderToken uses this request shape for GitHub Actions.
	s.mux.HandleFunc("GET /fixture/github-oidc", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer github-fixture" ||
			r.Header.Get("Accept") != "application/json" ||
			!slices.Equal(r.URL.Query()["audience"], []string{"api://fixture audience"}) ||
			r.URL.Query().Get("api-version") != "2.0" {
			http.Error(w, "invalid GitHub OIDC request", http.StatusBadRequest)
			return
		}
		oauthFixtureReply(w, http.StatusOK, map[string]string{"value": "fixture-jwt"})
	})
	// feature/oauthkey first tries clientcredentials with HTTP Basic, then falls back to form auth.
	s.mux.HandleFunc("POST /api/v2/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		client, secret, basic := r.BasicAuth()
		if !basic {
			client, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		}
		switch secret {
		case "tskey-client-malformed":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("<invalid JSON>"))
			return
		case "tskey-client-empty", "tskey-client-key-error":
			oauthFixtureReply(w, http.StatusOK, map[string]string{"access_token": secret})
			return
		}
		if client != "some-client-id" || r.PostFormValue("grant_type") != "client_credentials" ||
			(secret != "tskey-client-fixture" && (secret != "tskey-client-form" || basic)) {
			oauthFixtureReply(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client", "error_description": "client rejected"})
			return
		}
		oauthFixtureReply(w, http.StatusOK, map[string]string{"access_token": "oauth-access", "token_type": "Bearer"})
	})
	// feature/identityfederation uses oauth2.Config.Exchange with jwt and client_id parameters.
	s.mux.HandleFunc("POST /api/v2/oauth/token-exchange", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("client_id") != "fixture-client" || r.PostFormValue("jwt") != "fixture-jwt" ||
			r.PostFormValue("grant_type") != "authorization_code" || !r.PostForm.Has("code") {
			oauthFixtureReply(w, http.StatusForbidden, map[string]string{"error": "invalid JWT"})
			return
		}
		oauthFixtureReply(w, http.StatusOK, map[string]string{"access_token": "wif-access", "token_type": "Bearer"})
	})
	// client/tailscale.CreateKey uses bearer auth for OAuth and APIKey Basic auth for WIF.
	s.mux.HandleFunc("POST /api/v2/tailnet/-/keys", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer tskey-client-empty":
			oauthFixtureReply(w, http.StatusOK, map[string]string{"key": ""})
			return
		case "Bearer tskey-client-key-error":
			http.Error(w, strings.Repeat("upstream failed ", 256)+"end of response", http.StatusBadGateway)
			return
		}
		user, pass, basic := r.BasicAuth()
		oauth := r.Header.Get("Authorization") == "Bearer oauth-access" && r.UserAgent() == "tailscale-cli"
		wif := basic && user == "wif-access" && pass == "" && r.UserAgent() == "tailscale-cli-identity-federation"
		var body struct {
			Capabilities struct {
				Devices struct {
					Create struct {
						Reusable, Ephemeral, Preauthorized bool
						Tags                               []string
					}
				}
			}
		}
		if !(oauth || wif) || json.NewDecoder(r.Body).Decode(&body) != nil {
			oauthFixtureReply(w, http.StatusForbidden, map[string]string{"message": "invalid key request"})
			return
		}
		key := body.Capabilities.Devices.Create
		if key.Reusable || key.Ephemeral || !key.Preauthorized || !slices.Equal(key.Tags, []string{"tag:fixture"}) {
			oauthFixtureReply(w, http.StatusBadRequest, map[string]string{"message": "invalid key capabilities"})
			return
		}
		oauthFixtureReply(w, http.StatusOK, map[string]string{"key": authKey})
	})
}

func oauthFixtureReply(w http.ResponseWriter, code int, data map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}
