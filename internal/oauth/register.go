package oauth

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const (
	maxRegBody  = 16 << 10
	maxRedirect = 5
	maxURILen   = 512
	maxNameLen  = 100
)

// client is the sealed client_id payload; the proxy keeps no registration state.
type client struct {
	Name         string   `json:"n"`
	RedirectURIs []string `json:"r"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	fail := func(code, desc string, attrs ...any) {
		s.failed(r, "register", code, desc, attrs...)
		oauthErr(w, http.StatusBadRequest, code, desc)
	}
	var m oauthex.ClientRegistrationMetadata
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRegBody)).Decode(&m); err != nil {
		fail("invalid_client_metadata", "invalid or oversized JSON body")
		return
	}
	if len(m.ClientName) > maxNameLen {
		fail("invalid_client_metadata", "client_name too long")
		return
	}
	if len(m.RedirectURIs) == 0 || len(m.RedirectURIs) > maxRedirect {
		fail("invalid_redirect_uri", "1 to 5 redirect_uris required", "client_name", trunc(m.ClientName), "count", len(m.RedirectURIs))
		return
	}
	for _, u := range m.RedirectURIs {
		if len(u) > maxURILen || !s.allowlist.Allowed(u) {
			fail("invalid_redirect_uri", "redirect URI not allowed", "client_name", trunc(m.ClientName), "redirect_uri", trunc(u))
			return
		}
	}
	slog.Info("register", "client_name", m.ClientName, "redirect_uris", m.RedirectURIs)
	id, err := s.sealer.Seal("client", client{Name: m.ClientName, RedirectURIs: m.RedirectURIs}, 365*24*time.Hour)
	if err != nil {
		s.failed(r, "register", "server_error", "cannot issue client_id")
		oauthErr(w, http.StatusInternalServerError, "server_error", "cannot issue client_id")
		return
	}
	s.m.OAuth(r.Context(), "register", "ok")
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        time.Now().Unix(),
		"client_name":                m.ClientName,
		"redirect_uris":              m.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}
