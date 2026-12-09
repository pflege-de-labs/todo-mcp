package oauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	cbURI = "http://localhost:3000/cb"
	chal  = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func regClient(t *testing.T, s *Sealer, name string) string {
	t.Helper()
	id, err := s.Seal("client", client{Name: name, RedirectURIs: []string{cbURI}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func authQuery(id string, extra url.Values) string {
	q := url.Values{"client_id": {id}, "redirect_uri": {cbURI}, "response_type": {"code"},
		"code_challenge": {chal}, "code_challenge_method": {"S256"}, "state": {"cs"}}
	for k, v := range extra {
		q[k] = v
	}
	return "/authorize?" + q.Encode()
}

func get(mux http.Handler, target, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func post(mux http.Handler, tx, origin, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/authorize", strings.NewReader(url.Values{"tx": {tx}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func cookieOf(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, cookiePrefix) {
			return c
		}
	}
	t.Fatal("no tx cookie")
	return nil
}

func txOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	const m = `name="tx" value="`
	b := rec.Body.String()
	i := strings.Index(b, m)
	if i < 0 {
		t.Fatalf("no tx field: %s", b)
	}
	b = b[i+len(m):]
	return b[:strings.Index(b, `"`)]
}

func TestAuthorizeRejectsBeforeRedirect(t *testing.T) {
	mux, s := newTestServer(t)
	id := regClient(t, s, "x")
	for name, target := range map[string]string{
		"unknown client": authQuery("bogus", nil),
		"bad redirect":   authQuery(id, url.Values{"redirect_uri": {"http://localhost:3000/other"}}),
	} {
		rec := get(mux, target, "")
		if rec.Code != 400 || rec.Header().Get("Location") != "" {
			t.Errorf("%s: %d loc=%q", name, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestAuthorizeRejectsRedirectOutsideAllowlist(t *testing.T) {
	mux, s := newTestServer(t)
	evil := "https://evil.example/cb"
	id, _ := s.Seal("client", client{RedirectURIs: []string{evil}}, time.Hour)
	rec := get(mux, authQuery(id, url.Values{"redirect_uri": {evil}}), "")
	if rec.Code != 400 || rec.Header().Get("Location") != "" {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestAuthorizeErrorsRedirect(t *testing.T) {
	mux, s := newTestServer(t)
	id := regClient(t, s, "x")
	rec := get(mux, authQuery(id, url.Values{"code_challenge": {""}}), "")
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 302 || loc == nil || !strings.HasPrefix(loc.String(), cbURI) ||
		loc.Query().Get("error") != "invalid_request" || loc.Query().Get("state") != "cs" ||
		loc.Query().Get("iss") != base {
		t.Fatalf("%d %v", rec.Code, loc)
	}
}

func TestConsentPageEscapesClientName(t *testing.T) {
	mux, s := newTestServer(t)
	rec := get(mux, authQuery(regClient(t, s, "<script>x</script>"), nil), "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "&lt;script&gt;") || strings.Contains(rec.Body.String(), "<script>") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	h := rec.Header()
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Content-Security-Policy") != "frame-ancestors 'none'" ||
		h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("headers %v", h)
	}
	c := cookieOf(t, rec)
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || c.MaxAge != 1200 {
		t.Errorf("cookie %+v", c)
	}
}

func TestConsentRedirectIgnoresClientResource(t *testing.T) {
	mux, s := newTestServer(t)
	rec := get(mux, authQuery(regClient(t, s, "x"), url.Values{"resource": {"https://other"}, "scope": {"foo"}}), "")
	c := cookieOf(t, rec)
	rec = post(mux, txOf(t, rec), base, c.Name+"="+c.Value)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 302 || err != nil || loc.Host != "login.microsoftonline.com" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	q := loc.Query()
	if q.Get("client_id") != "cid" || q.Get("redirect_uri") != base+"/oauth/callback" ||
		q.Get("scope") != "api://cid/access offline_access openid" || q.Get("code_challenge_method") != "S256" ||
		q.Get("response_type") != "code" || q.Get("response_mode") != "query" || q.Get("code_challenge") == "" ||
		q.Has("resource") {
		t.Errorf("query %v", q)
	}
	var tx authTx
	if err := s.Open("state", q.Get("state"), &tx); err != nil || tx.EntraVerifier == "" || s256(tx.EntraVerifier) != q.Get("code_challenge") {
		t.Errorf("state %v %+v", err, tx)
	}
}

func TestConsentRequiresOriginAndCookie(t *testing.T) {
	mux, s := newTestServer(t)
	rec := get(mux, authQuery(regClient(t, s, "x"), nil), "")
	tx, c := txOf(t, rec), cookieOf(t, rec)
	ck := c.Name + "=" + c.Value
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no cookie":    post(mux, tx, base, ""),
		"wrong cookie": post(mux, tx, base, c.Name+"=other"),
	} {
		if rec.Code != 400 || rec.Header().Get("Location") != "" {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	for name, origin := range map[string]string{"evil": "https://evil.example", "missing": "", "null": "null", "http": "http://mcp.example.com"} {
		if rec := post(mux, tx, origin, ck); rec.Code != 403 {
			t.Errorf("origin %s: %d", name, rec.Code)
		}
	}
}

// entraState runs browser A through consent and returns its cookie and Entra state.
func entraState(t *testing.T, mux http.Handler, s *Sealer) (string, string) {
	t.Helper()
	rec := get(mux, authQuery(regClient(t, s, "x"), nil), "")
	c := cookieOf(t, rec)
	ck := c.Name + "=" + c.Value
	loc, _ := url.Parse(post(mux, txOf(t, rec), base, ck).Header().Get("Location"))
	return ck, loc.Query().Get("state")
}

func TestCallbackRequiresBrowserCookie(t *testing.T) {
	mux, s := newTestServer(t)
	_, state := entraState(t, mux, s)
	rec := get(mux, "/oauth/callback?code=ec&state="+url.QueryEscape(state), "")
	if rec.Code != 400 || rec.Header().Get("Location") != "" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
}

func TestCallbackRedirectsWithCode(t *testing.T) {
	mux, s := newTestServer(t)
	ck, state := entraState(t, mux, s)
	ec := strings.Repeat("e", 1500)
	rec := get(mux, "/oauth/callback?code="+ec+"&state="+url.QueryEscape(state), ck)
	loc := rec.Header().Get("Location")
	u, _ := url.Parse(loc)
	if rec.Code != 302 || !strings.HasPrefix(loc, cbURI+"?") || u.Query().Get("state") != "cs" ||
		u.Query().Get("iss") != base || len(loc) >= 4096 {
		t.Fatalf("%d %s", rec.Code, loc)
	}
	t.Logf("client Location length: %d", len(loc))
	var cd codeData
	if err := s.Open("code", u.Query().Get("code"), &cd); err != nil || cd.EntraCode != ec || cd.Challenge != chal || cd.EntraVerifier == "" || cd.ClientHash == "" {
		t.Errorf("code %v %+v", err, cd)
	}
	if c := cookieOf(t, rec); c.MaxAge >= 0 || !c.Secure || !c.HttpOnly {
		t.Errorf("cookie not cleared %+v", c)
	}
}

func TestCallbackEntraError(t *testing.T) {
	mux, s := newTestServer(t)
	ck, state := entraState(t, mux, s)
	rec := get(mux, "/oauth/callback?error=access_denied&error_description=no&state="+url.QueryEscape(state), ck)
	u, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 302 || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "cs" || u.Query().Has("code") {
		t.Fatalf("%d %v", rec.Code, u)
	}
}

func TestAuthorizeBadParamsRedirect(t *testing.T) {
	mux, s := newTestServer(t)
	id := regClient(t, s, "x")
	for name, c := range map[string]struct {
		extra url.Values
		want  string
	}{
		"token":      {url.Values{"response_type": {"token"}}, "unsupported_response_type"},
		"plain":      {url.Values{"code_challenge_method": {"plain"}}, "invalid_request"},
		"short chal": {url.Values{"code_challenge": {"abc"}}, "invalid_request"},
		"long state": {url.Values{"state": {strings.Repeat("s", 513)}}, "invalid_request"},
	} {
		rec := get(mux, authQuery(id, c.extra), "")
		u, _ := url.Parse(rec.Header().Get("Location"))
		if rec.Code != 302 || u == nil || u.Query().Get("error") != c.want {
			t.Errorf("%s: %d %v", name, rec.Code, u)
		}
	}
}

func TestCallbackWithoutCode(t *testing.T) {
	mux, s := newTestServer(t)
	ck, state := entraState(t, mux, s)
	rec := get(mux, "/oauth/callback?state="+url.QueryEscape(state), ck)
	u, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 302 || u.Query().Get("error") != "invalid_request" {
		t.Fatalf("%d %v", rec.Code, u)
	}
}

// Two sign-ins in one browser: finishing the second must not break the first (claude.ai may start two at once).
func TestParallelSignInsKeepTheirCookies(t *testing.T) {
	mux, s := newTestServer(t)
	id := regClient(t, s, "x")
	recA, recB := get(mux, authQuery(id, nil), ""), get(mux, authQuery(id, nil), "")
	a, b := cookieOf(t, recA), cookieOf(t, recB)
	if a.Name == b.Name {
		t.Fatalf("same cookie name %s", a.Name)
	}
	jar := a.Name + "=" + a.Value + "; " + b.Name + "=" + b.Value
	locB, _ := url.Parse(post(mux, txOf(t, recB), base, jar).Header().Get("Location"))
	if rec := get(mux, "/oauth/callback?code=ec&state="+url.QueryEscape(locB.Query().Get("state")), jar); rec.Code != 302 || cookieOf(t, rec).Name != b.Name {
		t.Fatalf("B callback %d", rec.Code)
	}
	// B's callback cleared only B's cookie; A still has its own.
	if rec := post(mux, txOf(t, recA), base, a.Name+"="+a.Value); rec.Code != 302 {
		t.Fatalf("A consent %d %s", rec.Code, rec.Body)
	}
}

func TestErrorPageIsStyledHTML(t *testing.T) {
	mux, s := newTestServer(t)
	rec := post(mux, txOf(t, get(mux, authQuery(regClient(t, s, "x"), nil), "")), base, "")
	h, b := rec.Header(), rec.Body.String()
	if rec.Code != 400 || h.Get("Content-Type") != "text/html; charset=utf-8" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" ||
		!strings.Contains(b, "browser session missing, start again") || !strings.Contains(b, "<style>") {
		t.Fatalf("%d %v %s", rec.Code, h, b)
	}
}
