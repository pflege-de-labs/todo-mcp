package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

const (
	cookiePrefix = "__Host-todo_tx_"
	maxState     = 512
	maxForm      = 16 << 10
)

var b64url = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// authTx is the sealed authorization transaction; it never holds the client_id itself (URL length).
type authTx struct {
	ClientHash    string `json:"c"`
	RedirectURI   string `json:"r"`
	State         string `json:"s"`
	Challenge     string `json:"p"`
	CookieHash    string `json:"b"`
	EntraVerifier string `json:"v,omitempty"`
}

// codeData is kept minimal because the sealed code travels in a length-limited redirect URL.
type codeData struct {
	ClientHash    string `json:"c"`
	RedirectURI   string `json:"r"`
	Challenge     string `json:"p"`
	EntraVerifier string `json:"v"`
	EntraCode     string `json:"e"`
}

//go:embed consent.html error.html style.html
var pageFS embed.FS

var pages = template.Must(template.ParseFS(pageFS, "*.html"))

func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin")
}

func s256(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// cookieFor names the browser cookie per transaction, so parallel sign-ins in one browser do not overwrite each other.
func cookieFor(hash string) string { return cookiePrefix + hash[:16] }

func (s *Server) setCookie(w http.ResponseWriter, hash, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieFor(hash), Value: val, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// browserBound checks the transaction's cookie against the hash sealed in it.
func browserBound(r *http.Request, hash string) bool {
	c, err := r.Cookie(cookieFor(hash))
	return err == nil && subtle.ConstantTimeCompare([]byte(s256(c.Value)), []byte(hash)) == 1
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, endpoint, outcome string, status int, msg string, attrs ...any) {
	s.failed(r, endpoint, outcome, msg, attrs...)
	pageHeaders(w)
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, "error.html", msg)
}

func (s *Server) redirectErr(w http.ResponseWriter, r *http.Request, endpoint, ru, state, code, desc string) {
	s.failed(r, endpoint, code, desc)
	u, err := url.Parse(ru)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	q.Set("error", code)
	q.Set("error_description", desc)
	q.Set("iss", s.cfg.BaseURL)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound) // #nosec G710 -- redirect_uri was matched against the sealed client registration and allowlist
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var c client
	if err := s.sealer.Open("client", q.Get("client_id"), &c); err != nil {
		s.page(w, r, "authorize", "invalid_client", 400, "unknown client_id", "redirect_uri", trunc(q.Get("redirect_uri")))
		return
	}
	ru := q.Get("redirect_uri")
	// Registrations outlive allowlist changes, so both checks are needed.
	if !RedirectMatches(c.RedirectURIs, ru) || !s.allowlist.Allowed(ru) {
		s.page(w, r, "authorize", "invalid_redirect_uri", 400, "redirect_uri not allowed for this client",
			"client_name", c.Name, "redirect_uri", trunc(ru), "registered", c.RedirectURIs)
		return
	}
	ruURL, err := url.Parse(ru)
	if err != nil {
		s.page(w, r, "authorize", "invalid_redirect_uri", 400, "invalid redirect_uri", "client_name", c.Name, "redirect_uri", trunc(ru))
		return
	}
	fail := func(code, desc string) { s.redirectErr(w, r, "authorize", ru, q.Get("state"), code, desc) }
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only code is supported")
		return
	}
	if len(q.Get("code_challenge")) != 43 || !b64url.MatchString(q.Get("code_challenge")) || q.Get("code_challenge_method") != "S256" {
		fail("invalid_request", "PKCE with S256 required")
		return
	}
	if len(q.Get("state")) > maxState {
		fail("invalid_request", "state too long")
		return
	}
	slog.Info("authorize", "client_name", c.Name, "scope", trunc(q.Get("scope")), "resource", trunc(q.Get("resource")))
	cookie := rand.Text()
	tx := authTx{ClientHash: s256(q.Get("client_id")), RedirectURI: ru,
		State: q.Get("state"), Challenge: q.Get("code_challenge"), CookieHash: s256(cookie)}
	sealed, err := s.sealer.Seal("tx", tx, 10*time.Minute)
	if err != nil {
		fail("server_error", "cannot start authorization")
		return
	}
	name := c.Name
	if name == "" {
		name = "An unnamed application"
	}
	// Outlives the 10-min tx and the fresh 10-min state sealed at consent.
	s.setCookie(w, tx.CookieHash, cookie, 1200)
	pageHeaders(w)
	s.m.OAuth(r.Context(), "authorize", "ok")
	_ = pages.ExecuteTemplate(w, "consent.html", map[string]string{"Name": name, "Host": ruURL.Host, "Tx": sealed})
}

func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	base, err := url.Parse(s.cfg.BaseURL)
	if err != nil || r.Header.Get("Origin") != base.Scheme+"://"+base.Host {
		s.page(w, r, "consent", "bad_origin", 403, "forbidden")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	var tx authTx
	if err := s.sealer.Open("tx", r.PostFormValue("tx"), &tx); err != nil {
		s.page(w, r, "consent", "expired", 400, "login request expired, start again")
		return
	}
	if !browserBound(r, tx.CookieHash) {
		s.page(w, r, "consent", "no_cookie", 400, "browser session missing, start again")
		return
	}
	tx.EntraVerifier = rand.Text() + rand.Text()
	state, err := s.sealer.Seal("state", tx, 10*time.Minute)
	if err != nil {
		s.redirectErr(w, r, "consent", tx.RedirectURI, tx.State, "server_error", "cannot continue authorization")
		return
	}
	q := url.Values{
		"client_id":             {s.cfg.ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {s.cfg.BaseURL + "/oauth/callback"},
		"response_mode":         {"query"},
		"scope":                 {s.cfg.APIScope() + " offline_access openid"},
		"state":                 {state},
		"code_challenge":        {s256(tx.EntraVerifier)},
		"code_challenge_method": {"S256"},
	}
	s.m.OAuth(r.Context(), "consent", "ok")
	http.Redirect(w, r, s.cfg.EntraEndpoint("authorize")+"?"+q.Encode(), http.StatusFound)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var tx authTx
	if err := s.sealer.Open("state", q.Get("state"), &tx); err != nil {
		s.page(w, r, "callback", "expired", 400, "login request expired, start again")
		return
	}
	if !browserBound(r, tx.CookieHash) {
		s.page(w, r, "callback", "no_cookie", 400, "browser session missing, start again")
		return
	}
	s.setCookie(w, tx.CookieHash, "", -1)
	if e := q.Get("error"); e != "" {
		slog.Warn("entra error", "error", e, "description", q.Get("error_description"))
		s.redirectErr(w, r, "callback", tx.RedirectURI, tx.State, "access_denied", "Microsoft sign-in was not completed")
		return
	}
	if q.Get("code") == "" {
		s.redirectErr(w, r, "callback", tx.RedirectURI, tx.State, "invalid_request", "no authorization code from Microsoft")
		return
	}
	// Entra exchange is deferred to /token so Entra enforces single use of the code.
	code, err := s.sealer.Seal("code", codeData{ClientHash: tx.ClientHash, RedirectURI: tx.RedirectURI,
		Challenge: tx.Challenge, EntraVerifier: tx.EntraVerifier, EntraCode: q.Get("code")}, 5*time.Minute)
	u, perr := url.Parse(tx.RedirectURI)
	if err != nil || perr != nil {
		s.redirectErr(w, r, "callback", tx.RedirectURI, tx.State, "server_error", "cannot issue code")
		return
	}
	rq := u.Query()
	rq.Set("code", code)
	rq.Set("iss", s.cfg.BaseURL)
	if tx.State != "" {
		rq.Set("state", tx.State)
	}
	u.RawQuery = rq.Encode()
	s.m.OAuth(r.Context(), "callback", "ok")
	http.Redirect(w, r, u.String(), http.StatusFound)
}
