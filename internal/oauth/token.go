package oauth

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/ema"
	"github.com/pflege-de-labs/todo-mcp/internal/resource"
)

// rtData is the sealed refresh token handed to clients; Entra's token stays inside.
type rtData struct{ ClientHash, RT string }

var pkceVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// grantErrors are Entra errors caused by the user's grant, not by our configuration.
var grantErrors = map[string]bool{"invalid_grant": true, "interaction_required": true, "consent_required": true, "login_required": true}

func trunc(v string) string {
	if len(v) > 256 {
		return v[:256]
	}
	return v
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code, desc string) {
		s.failed(r, "token", code, desc, "grant_type", trunc(r.PostForm.Get("grant_type")))
		oauthErr(w, status, code, desc)
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		fail(400, "invalid_request", "content type must be application/x-www-form-urlencoded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		fail(400, "invalid_request", "bad form")
		return
	}
	f := r.PostForm
	slog.Info("token", "grant_type", f.Get("grant_type"), "resource", trunc(f.Get("resource")), "scope", trunc(f.Get("scope")))
	var c client
	if err := s.sealer.Open("client", f.Get("client_id"), &c); err != nil {
		fail(401, "invalid_client", "unknown or expired client_id")
		return
	}
	hash := s256(f.Get("client_id"))
	switch f.Get("grant_type") {
	case "authorization_code":
		var cd codeData
		if err := s.sealer.Open("code", f.Get("code"), &cd); err != nil {
			fail(400, "invalid_grant", "code invalid or expired")
			return
		}
		v := f.Get("code_verifier")
		if !eq(hash, cd.ClientHash) || f.Get("redirect_uri") != cd.RedirectURI {
			fail(400, "invalid_grant", "client_id or redirect_uri mismatch")
			return
		}
		if !pkceVerifier.MatchString(v) || !eq(s256(v), cd.Challenge) {
			fail(400, "invalid_grant", "PKCE verification failed")
			return
		}
		s.entraToken(w, r, hash, url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {cd.EntraCode},
			"redirect_uri":  {s.cfg.BaseURL + "/oauth/callback"},
			"code_verifier": {cd.EntraVerifier},
		})
	case "refresh_token":
		var rt rtData
		if err := s.sealer.Open("rt", f.Get("refresh_token"), &rt); err != nil || !eq(hash, rt.ClientHash) {
			fail(400, "invalid_grant", "refresh token invalid")
			return
		}
		s.entraToken(w, r, hash, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt.RT}})
	case jwtBearer:
		if s.ema == nil {
			fail(400, "unsupported_grant_type", "")
			return
		}
		if !slices.Contains(c.RedirectURIs, config.IDJAGRedirect) {
			fail(400, "unauthorized_client", "client is not registered for automatic connection")
			return
		}
		if res := f.Get("resource"); res != "" && !sameResource(res, s.cfg.BaseURL+"/mcp") {
			fail(400, "invalid_target", "resource is not this server")
			return
		}
		s.emaToken(w, r, f.Get("assertion"), f.Get("client_id"))
	default:
		fail(400, "unsupported_grant_type", "")
	}
}

const (
	jwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	emaTTL    = time.Hour // Claude re-asserts on expiry; bounds access after removal from the Claude org
)

// emaToken issues an access token for a Claude-issued assertion; no refresh token, per Claude's EMA guide.
func (s *Server) emaToken(w http.ResponseWriter, r *http.Request, assertion, clientID string) {
	oid, sub, err := s.ema.Exchange(r.Context(), assertion, clientID)
	if err != nil {
		e := &ema.Error{Code: "server_error", Check: "exchange", Desc: "automatic connection failed"}
		errors.As(err, &e)
		status := 400
		if e.Code == "server_error" {
			status = 500
		}
		s.failed(r, "token", e.Code, e.Desc, "grant_type", jwtBearer, "check", e.Check)
		oauthErr(w, status, e.Code, e.Desc)
		return
	}
	exp := time.Now().Add(emaTTL)
	tok, err := s.sealer.Seal(resource.EMAKind, resource.EMAToken{OID: oid, Exp: exp.Unix()}, emaTTL)
	if err != nil {
		s.failed(r, "token", "server_error", "cannot issue token", "grant_type", jwtBearer)
		oauthErr(w, 500, "server_error", "cannot issue token")
		return
	}
	slog.Info("ema token", "oid", oid, "sub", sub) // audit: who Claude asserted and whose data the token reaches
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.m.OAuth(r.Context(), "token", "ok")
	writeJSON(w, 200, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": int(emaTTL.Seconds()), "scope": "access"})
}

// sameResource compares URLs ignoring a trailing slash, host case and a default port.
func sameResource(a, b string) bool {
	norm := func(v string) string {
		u, err := url.Parse(v)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "\x00" + v
		}
		host := strings.ToLower(u.Hostname())
		defaultPort := map[string]string{"https": "443", "http": "80"}[u.Scheme]
		if p := u.Port(); p != "" && p != defaultPort {
			host += ":" + p
		}
		return strings.ToLower(u.Scheme) + "://" + host + strings.TrimSuffix(u.EscapedPath(), "/")
	}
	return norm(a) == norm(b)
}

func (s *Server) entraToken(w http.ResponseWriter, r *http.Request, clientHash string, v url.Values) {
	ctx := r.Context()
	v.Set("client_id", s.cfg.ClientID)
	v.Set("client_secret", s.cfg.ClientSecret)
	v.Set("scope", s.cfg.APIScope()+" offline_access openid")
	req, err := http.NewRequestWithContext(ctx, "POST", s.cfg.EntraEndpoint("token"), strings.NewReader(v.Encode()))
	if err != nil {
		s.failed(r, "token", "server_error", "token request failed")
		oauthErr(w, 500, "server_error", "token request failed")
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	start := time.Now()
	res, err := s.hc.Do(req)
	if err != nil {
		s.m.Upstream(ctx, "entra_token", 0, time.Since(start))
		slog.Warn("entra token transport", "err", err)
		s.failed(r, "token", "server_error", "cannot reach Microsoft")
		oauthErr(w, 500, "server_error", "cannot reach Microsoft")
		return
	}
	defer func() { _ = res.Body.Close() }()
	s.m.Upstream(ctx, "entra_token", res.StatusCode, time.Since(start))
	var t struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
		Desc         string `json:"error_description"`
	}
	derr := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&t)
	if res.StatusCode != 200 || derr != nil || t.AccessToken == "" {
		slog.Warn("entra token", "status", res.StatusCode, "error", t.Error, "desc", t.Desc, "decode_err", derr)
		s.failed(r, "token", "entra_error", "Entra token request failed", "entra_error", t.Error)
		switch {
		case res.StatusCode == 400 && derr == nil && grantErrors[t.Error]:
			oauthErr(w, 400, "invalid_grant", "Microsoft token request failed: "+t.Error)
		case res.StatusCode == 429 || res.StatusCode >= 500:
			oauthErr(w, 503, "temporarily_unavailable", "Microsoft is unavailable, retry later")
		default:
			oauthErr(w, 500, "server_error", "Microsoft token request failed")
		}
		return
	}
	resp := map[string]any{"access_token": t.AccessToken, "token_type": "Bearer", "expires_in": t.ExpiresIn, "scope": "access"}
	if t.RefreshToken != "" {
		rt, err := s.sealer.Seal("rt", rtData{ClientHash: clientHash, RT: t.RefreshToken}, 90*24*time.Hour)
		if err != nil {
			s.failed(r, "token", "server_error", "cannot issue refresh token")
			oauthErr(w, 500, "server_error", "cannot issue refresh token")
			return
		}
		resp["refresh_token"] = rt
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.m.OAuth(ctx, "token", "ok")
	writeJSON(w, 200, resp)
}
