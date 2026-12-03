// Throwaway spike: stateless OAuth proxy in front of Entra + OBO to Graph, one tool.
// Proves the handshake with Claude Code CLI and claude.ai; see SPIKE.md.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

type config struct {
	clientID, tenantID, secret, baseURL string
	key                                 []byte
}

func (c config) entra(p string) string {
	return "https://login.microsoftonline.com/" + c.tenantID + "/oauth2/v2.0/" + p
}
func (c config) apiScope() string { return "api://" + c.clientID + "/access" }

var cfg config

func main() {
	cfg = config{
		clientID: os.Getenv("CLIENT_ID"),
		tenantID: os.Getenv("TENANT_ID"),
		secret:   os.Getenv("CLIENT_SECRET"),
		baseURL:  strings.TrimSuffix(envOr("BASE_URL", "http://localhost:8080"), "/"),
	}
	if cfg.clientID == "" || cfg.tenantID == "" || cfg.secret == "" {
		slog.Error("CLIENT_ID, TENANT_ID and CLIENT_SECRET are required")
		os.Exit(1)
	}
	if k := os.Getenv("STATE_KEY"); k != "" {
		var err error
		if cfg.key, err = base64.StdEncoding.DecodeString(k); err != nil || len(cfg.key) != 32 {
			slog.Error("STATE_KEY must be 32 bytes, base64")
			os.Exit(1)
		}
	} else {
		// shortcut: random key breaks logins across restarts and replicas; real build requires STATE_KEY.
		cfg.key = make([]byte, 32)
		rand.Read(cfg.key)
		slog.Warn("STATE_KEY not set, using a random key")
	}

	jwks, err := keyfunc.NewDefaultCtx(context.Background(),
		[]string{"https://login.microsoftonline.com/" + cfg.tenantID + "/discovery/v2.0/keys"})
	if err != nil {
		slog.Error("jwks", "err", err)
		os.Exit(1)
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: "ms-todo", Version: "0.0.0-spike"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "todo_list_lists", Description: "List all Microsoft To Do task lists (id, displayName, wellknownListName)."}, listLists)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true})

	prmURL := cfg.baseURL + "/.well-known/oauth-protected-resource"
	prm := auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:             cfg.baseURL + "/mcp",
		AuthorizationServers: []string{cfg.baseURL},
		ResourceName:         "Microsoft To Do",
	})

	mux := http.NewServeMux()
	mux.Handle("GET /.well-known/oauth-protected-resource", prm)
	mux.Handle("GET /.well-known/oauth-protected-resource/mcp", prm)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", asMetadata)
	mux.HandleFunc("POST /register", register)
	mux.HandleFunc("GET /authorize", authorize)
	mux.HandleFunc("POST /authorize", consent)
	mux.HandleFunc("GET /oauth/callback", callback)
	mux.HandleFunc("POST /token", token)
	mux.Handle("/mcp", auth.RequireBearerToken(verifier(jwks), &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: prmURL, ClockSkew: time.Minute,
	})(mcpHandler))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })

	addr := envOr("ADDR", ":8080")
	slog.Info("listening", "addr", addr, "base", cfg.baseURL)
	if err := http.ListenAndServe(addr, logRequests(mux)); err != nil {
		slog.Error("serve", "err", err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// logRequests records what each client sends; the spike's point is to see that. Never logs tokens or codes.
func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		for _, k := range []string{"code", "state", "client_id", "code_challenge"} {
			if q.Has(k) {
				q.Set(k, "…")
			}
		}
		slog.Info("req", "method", r.Method, "path", r.URL.Path, "query", q.Encode(), "ua", r.UserAgent())
		h.ServeHTTP(w, r)
	})
}

// --- sealed state: everything the proxy must remember travels encrypted in client_id, state and code.

func seal(kind string, v any, ttl time.Duration) string {
	b, _ := json.Marshal(map[string]any{"k": kind, "v": v, "e": time.Now().Add(ttl).Unix()})
	blk, _ := aes.NewCipher(cfg.key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, b, nil))
}

func unseal(kind, s string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("malformed")
	}
	blk, _ := aes.NewCipher(cfg.key)
	gcm, _ := cipher.NewGCM(blk)
	if len(raw) < gcm.NonceSize() {
		return errors.New("malformed")
	}
	b, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return errors.New("invalid")
	}
	var env struct {
		K string          `json:"k"`
		V json.RawMessage `json:"v"`
		E int64           `json:"e"`
	}
	if json.Unmarshal(b, &env) != nil || env.K != kind {
		return errors.New("invalid")
	}
	if time.Now().Unix() > env.E {
		return errors.New("expired")
	}
	return json.Unmarshal(env.V, v)
}

type client struct {
	Name         string   `json:"n"`
	RedirectURIs []string `json:"r"`
}

type authTx struct {
	ClientID, RedirectURI, State, Challenge string
	EntraVerifier                           string `json:",omitempty"`
}

type codeData struct {
	Tx        authTx
	EntraCode string
}

type rtData struct {
	ClientID, RT string
}

// --- authorization server endpoints

func asMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, oauthex.AuthServerMeta{
		Issuer:                            cfg.baseURL,
		AuthorizationEndpoint:             cfg.baseURL + "/authorize",
		TokenEndpoint:                     cfg.baseURL + "/token",
		RegistrationEndpoint:              cfg.baseURL + "/register",
		JWKSURI:                           "https://login.microsoftonline.com/" + cfg.tenantID + "/discovery/v2.0/keys",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		ScopesSupported:                   []string{"access"},
	})
}

func register(w http.ResponseWriter, r *http.Request) {
	var m oauthex.ClientRegistrationMetadata
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&m); err != nil {
		oauthErr(w, 400, "invalid_client_metadata", "bad JSON")
		return
	}
	if len(m.RedirectURIs) == 0 {
		oauthErr(w, 400, "invalid_redirect_uri", "redirect_uris required")
		return
	}
	for _, u := range m.RedirectURIs {
		if !allowedRedirect(u) {
			oauthErr(w, 400, "invalid_redirect_uri", "redirect URIs must be https or http loopback: "+u)
			return
		}
	}
	slog.Info("register", "client_name", m.ClientName, "redirect_uris", m.RedirectURIs)
	// shortcut: client_id never expires and cannot be revoked; real build decides lifetime.
	id := seal("client", client{Name: m.ClientName, RedirectURIs: m.RedirectURIs}, 365*24*time.Hour)
	writeJSON(w, 201, map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        time.Now().Unix(),
		"client_name":                m.ClientName,
		"redirect_uris":              m.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

func allowedRedirect(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Fragment != "" || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname()))
}

func isLoopback(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// redirectMatches applies RFC 8252 §7.3: loopback redirects may use any port.
func redirectMatches(registered []string, got string) bool {
	g, err := url.Parse(got)
	if err != nil {
		return false
	}
	for _, r := range registered {
		if r == got {
			return true
		}
		ru, err := url.Parse(r)
		if err == nil && ru.Scheme == "http" && isLoopback(ru.Hostname()) &&
			g.Scheme == "http" && g.Hostname() == ru.Hostname() && g.Path == ru.Path && g.RawQuery == ru.RawQuery {
			return true
		}
	}
	return false
}

var consentPage = template.Must(template.New("c").Parse(`<!doctype html><html lang="en"><meta charset="utf-8">
<title>Allow access to Microsoft To Do</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto">
<h1>Allow access?</h1>
<p><strong>{{.Name}}</strong> wants to read and change your Microsoft To Do lists and tasks.</p>
<p>After you allow, you will sign in with Microsoft, then return to <code>{{.Host}}</code>.</p>
<form method="post" action="/authorize"><input type="hidden" name="tx" value="{{.Tx}}">
<button type="submit">Allow</button></form></body></html>`))

func authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var c client
	if err := unseal("client", q.Get("client_id"), &c); err != nil {
		http.Error(w, "unknown client_id", 400) // never redirect to an unverified redirect_uri
		return
	}
	ru := q.Get("redirect_uri")
	if !redirectMatches(c.RedirectURIs, ru) {
		http.Error(w, "redirect_uri not registered for this client", 400)
		return
	}
	fail := func(code, desc string) { redirectErr(w, r, ru, q.Get("state"), code, desc) }
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only code")
		return
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		fail("invalid_request", "PKCE S256 required")
		return
	}
	slog.Info("authorize", "client_name", c.Name, "scope", q.Get("scope"), "resource", q.Get("resource"))
	tx := authTx{ClientID: q.Get("client_id"), RedirectURI: ru, State: q.Get("state"), Challenge: q.Get("code_challenge")}
	ruURL, _ := url.Parse(ru)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	name := c.Name
	if name == "" {
		name = "An unnamed application"
	}
	consentPage.Execute(w, map[string]string{"Name": name, "Host": ruURL.Host, "Tx": seal("tx", tx, 10*time.Minute)})
}

func consent(w http.ResponseWriter, r *http.Request) {
	var tx authTx
	if err := unseal("tx", r.PostFormValue("tx"), &tx); err != nil {
		http.Error(w, "login request expired, start again", 400)
		return
	}
	tx.EntraVerifier = rand.Text() + rand.Text()
	q := url.Values{
		"client_id":             {cfg.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {cfg.baseURL + "/oauth/callback"},
		"response_mode":         {"query"},
		"scope":                 {cfg.apiScope() + " offline_access openid"},
		"state":                 {seal("entrastate", tx, 10*time.Minute)},
		"code_challenge":        {s256(tx.EntraVerifier)},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, cfg.entra("authorize")+"?"+q.Encode(), http.StatusFound)
}

func callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var tx authTx
	if err := unseal("entrastate", q.Get("state"), &tx); err != nil {
		http.Error(w, "login request expired, start again", 400)
		return
	}
	if e := q.Get("error"); e != "" {
		slog.Warn("entra error", "error", e, "desc", q.Get("error_description"))
		redirectErr(w, r, tx.RedirectURI, tx.State, "access_denied", "Microsoft sign-in failed: "+e)
		return
	}
	// Defer the Entra code exchange to /token: Entra then enforces single use of our code.
	code := seal("code", codeData{Tx: tx, EntraCode: q.Get("code")}, 5*time.Minute)
	u, _ := url.Parse(tx.RedirectURI)
	rq := u.Query()
	rq.Set("code", code)
	rq.Set("iss", cfg.baseURL)
	if tx.State != "" {
		rq.Set("state", tx.State)
	}
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, 400, "invalid_request", "bad form")
		return
	}
	f := r.PostForm
	slog.Info("token", "grant_type", f.Get("grant_type"), "resource", f.Get("resource"), "scope", f.Get("scope"))
	switch f.Get("grant_type") {
	case "authorization_code":
		var cd codeData
		if err := unseal("code", f.Get("code"), &cd); err != nil {
			oauthErr(w, 400, "invalid_grant", "code "+err.Error())
			return
		}
		if f.Get("client_id") != cd.Tx.ClientID || f.Get("redirect_uri") != cd.Tx.RedirectURI {
			oauthErr(w, 400, "invalid_grant", "client_id or redirect_uri mismatch")
			return
		}
		if subtle.ConstantTimeCompare([]byte(s256(f.Get("code_verifier"))), []byte(cd.Tx.Challenge)) != 1 {
			oauthErr(w, 400, "invalid_grant", "PKCE verification failed")
			return
		}
		entraToken(w, cd.Tx.ClientID, url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {cd.EntraCode},
			"redirect_uri":  {cfg.baseURL + "/oauth/callback"},
			"code_verifier": {cd.Tx.EntraVerifier},
			"scope":         {cfg.apiScope() + " offline_access openid"},
		})
	case "refresh_token":
		var rt rtData
		if err := unseal("rt", f.Get("refresh_token"), &rt); err != nil || rt.ClientID != f.Get("client_id") {
			oauthErr(w, 400, "invalid_grant", "refresh token invalid")
			return
		}
		entraToken(w, rt.ClientID, url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt.RT},
			"scope":         {cfg.apiScope() + " offline_access openid"},
		})
	default:
		oauthErr(w, 400, "unsupported_grant_type", "")
	}
}

// entraToken redeems at Entra with our secret and hands the client Entra's access token
// plus a refresh token sealed to that client.
func entraToken(w http.ResponseWriter, clientID string, v url.Values) {
	v.Set("client_id", cfg.clientID)
	v.Set("client_secret", cfg.secret)
	var t struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
		Desc         string `json:"error_description"`
	}
	status, err := postForm(cfg.entra("token"), v, &t)
	if err != nil || status != 200 {
		slog.Warn("entra token", "status", status, "error", t.Error, "desc", t.Desc, "err", err)
		oauthErr(w, 400, "invalid_grant", "Microsoft token request failed: "+t.Error)
		return
	}
	resp := map[string]any{"access_token": t.AccessToken, "token_type": "Bearer", "expires_in": t.ExpiresIn, "scope": "access"}
	if t.RefreshToken != "" {
		// shortcut: 90 days mirrors Entra's default refresh-token lifetime; real build checks tenant policy.
		resp["refresh_token"] = seal("rt", rtData{ClientID: clientID, RT: t.RefreshToken}, 90*24*time.Hour)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, resp)
}

// --- resource server

func verifier(jwks keyfunc.Keyfunc) auth.TokenVerifier {
	iss := "https://login.microsoftonline.com/" + cfg.tenantID + "/v2.0"
	p := jwt.NewParser(jwt.WithIssuer(iss), jwt.WithAudience(cfg.clientID), jwt.WithExpirationRequired(),
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithLeeway(time.Minute))
	return func(_ context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
		claims := jwt.MapClaims{}
		if _, err := p.ParseWithClaims(raw, claims, jwks.Keyfunc); err != nil {
			slog.Info("token rejected", "err", err)
			return nil, auth.ErrInvalidToken
		}
		scp, _ := claims["scp"].(string)
		tid, _ := claims["tid"].(string)
		oid, _ := claims["oid"].(string)
		if tid != cfg.tenantID || oid == "" {
			return nil, auth.ErrInvalidToken
		}
		exp, _ := claims.GetExpirationTime()
		return &auth.TokenInfo{Scopes: strings.Fields(scp), Expiration: exp.Time, UserID: oid,
			Extra: map[string]any{"raw": raw}}, nil
	}
}

type empty struct{}

type list struct {
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	WellknownListName string `json:"wellknownListName,omitempty"`
}

func listLists(ctx context.Context, req *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, struct {
	Lists []list `json:"lists"`
}, error) {
	var out struct {
		Lists []list `json:"lists"`
	}
	ti := req.Extra.TokenInfo
	if ti == nil || !slices.Contains(ti.Scopes, "access") {
		return nil, out, errors.New("not authenticated")
	}
	gt, err := obo(ti.Extra["raw"].(string))
	if err != nil {
		return nil, out, err
	}
	// shortcut: no paging, no 429 retry; the port brings those over from graph.ts.
	greq, _ := http.NewRequestWithContext(ctx, "GET", "https://graph.microsoft.com/v1.0/me/todo/lists", nil)
	greq.Header.Set("Authorization", "Bearer "+gt)
	res, err := http.DefaultClient.Do(greq)
	if err != nil {
		return nil, out, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, out, fmt.Errorf("Microsoft Graph error %d", res.StatusCode)
	}
	var page struct{ Value []list }
	if err := json.NewDecoder(res.Body).Decode(&page); err != nil {
		return nil, out, err
	}
	out.Lists = page.Value
	return nil, out, nil
}

// obo swaps the caller's token for a Graph token for the same user.
// shortcut: no cache, one Entra call per tool call; real build caches per user until expiry.
func obo(assertion string) (string, error) {
	var t struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Desc        string `json:"error_description"`
	}
	status, err := postForm(cfg.entra("token"), url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"client_id":           {cfg.clientID},
		"client_secret":       {cfg.secret},
		"assertion":           {assertion},
		"scope":               {"https://graph.microsoft.com/Tasks.ReadWrite"},
		"requested_token_use": {"on_behalf_of"},
	}, &t)
	if err != nil || status != 200 {
		slog.Warn("obo", "status", status, "error", t.Error, "desc", t.Desc, "err", err)
		return "", fmt.Errorf("could not get a Microsoft Graph token (%s)", t.Error)
	}
	return t.AccessToken, nil
}

// --- helpers

func postForm(u string, v url.Values, out any) (int, error) {
	res, err := http.Post(u, "application/x-www-form-urlencoded", bytes.NewBufferString(v.Encode()))
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return res.StatusCode, json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}

func s256(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func oauthErr(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func redirectErr(w http.ResponseWriter, r *http.Request, ru, state, code, desc string) {
	u, _ := url.Parse(ru)
	q := u.Query()
	q.Set("error", code)
	q.Set("error_description", desc)
	q.Set("iss", cfg.baseURL)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}
