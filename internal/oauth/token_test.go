package oauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

type tokenEnv struct {
	mux    *http.ServeMux
	s      *Sealer
	entra  *httptest.Server
	seen   url.Values
	status int
	body   string
	ids    map[string]string
}

func newTokenEnv(t *testing.T) *tokenEnv {
	t.Helper()
	e := &tokenEnv{status: 200,
		body: `{"access_token":"AT","refresh_token":"RT1","id_token":"IDT","expires_in":3599}`}
	e.entra = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		e.seen = r.PostForm
		w.WriteHeader(e.status)
		_, _ = w.Write([]byte(e.body))
	}))
	t.Cleanup(e.entra.Close)
	var err error
	if e.s, err = NewSealer(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	a, _ := ParseAllowlist([]string{"http://localhost:*"})
	m, _, err := telemetry.New()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{BaseURL: base, TenantID: "tid", ClientID: "cid", ClientSecret: "sec", EntraURL: e.entra.URL}
	e.mux = http.NewServeMux()
	NewServer(cfg, e.s, a, e.entra.Client(), m).Register(e.mux)
	return e
}

// cid returns a stable sealed client_id per name, as DCR would issue.
func (e *tokenEnv) cid(t *testing.T, name string) string {
	t.Helper()
	if e.ids == nil {
		e.ids = map[string]string{}
	}
	if e.ids[name] == "" {
		id, err := e.s.Seal("client", client{Name: name}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		e.ids[name] = id
	}
	return e.ids[name]
}

func (e *tokenEnv) code(t *testing.T, cid string, ttl time.Duration) string {
	t.Helper()
	c, err := e.s.Seal("code", codeData{ClientHash: s256(cid), RedirectURI: cbURI, Challenge: chal,
		EntraVerifier: "ev", EntraCode: "ec"}, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *tokenEnv) post(f url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *tokenEnv) codeForm(code, cid string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {cid},
		"redirect_uri": {cbURI}, "code_verifier": {verifier}}
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var b map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	return b["error"]
}

func TestTokenAuthorizationCode(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.post(e.codeForm(e.code(t, e.cid(t, "c1"), time.Minute), e.cid(t, "c1")))
	if rec.Code != 200 {
		t.Fatalf("code %d: %s", rec.Code, rec.Body)
	}
	if e.seen.Get("client_secret") != "sec" || e.seen.Get("code_verifier") != "ev" || e.seen.Has("resource") ||
		e.seen.Get("code") != "ec" || e.seen.Get("redirect_uri") != base+"/oauth/callback" {
		t.Fatalf("entra saw %v", e.seen)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Fatal("cache headers")
	}
	if strings.Contains(rec.Body.String(), "IDT") {
		t.Fatal("id_token leaked")
	}
	var r struct {
		AccessToken, TokenType, Scope, RefreshToken string
		ExpiresIn                                   int
	}
	_ = json.Unmarshal([]byte(strings.NewReplacer("access_token", "accesstoken", "token_type", "tokentype",
		"refresh_token", "refreshtoken", "expires_in", "expiresin").Replace(rec.Body.String())), &r)
	if r.AccessToken != "AT" || r.TokenType != "Bearer" || r.Scope != "access" || r.ExpiresIn != 3599 {
		t.Fatalf("resp %s", rec.Body)
	}
	var rt rtData
	if err := e.s.Open("rt", r.RefreshToken, &rt); err != nil || rt.RT != "RT1" || rt.ClientHash != s256(e.cid(t, "c1")) {
		t.Fatalf("rt %v %+v", err, rt)
	}
	rec = e.post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r.RefreshToken}, "client_id": {e.cid(t, "c1")}})
	if rec.Code != 200 || e.seen.Get("refresh_token") != "RT1" || e.seen.Has("resource") {
		t.Fatalf("refresh %d %v", rec.Code, e.seen)
	}
}

func TestTokenRejects(t *testing.T) {
	e := newTokenEnv(t)
	rt, _ := e.s.Seal("rt", rtData{ClientHash: s256(e.cid(t, "c1")), RT: "x"}, time.Hour)
	for name, f := range map[string]url.Values{
		"wrong verifier": func() url.Values {
			f := e.codeForm(e.code(t, e.cid(t, "c1"), time.Minute), e.cid(t, "c1"))
			f.Set("code_verifier", strings.Repeat("a", 43))
			return f
		}(),
		"short verifier": func() url.Values {
			f := e.codeForm(e.code(t, e.cid(t, "c1"), time.Minute), e.cid(t, "c1"))
			f.Set("code_verifier", "short")
			return f
		}(),
		"other client": e.codeForm(e.code(t, e.cid(t, "c1"), time.Minute), e.cid(t, "c2")),
		"other redirect": func() url.Values {
			f := e.codeForm(e.code(t, e.cid(t, "c1"), time.Minute), e.cid(t, "c1"))
			f.Set("redirect_uri", "http://localhost:1/other")
			return f
		}(),
		"expired":         e.codeForm(e.code(t, e.cid(t, "c1"), -time.Minute), e.cid(t, "c1")),
		"rt other client": {"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {e.cid(t, "c2")}},
	} {
		e.seen = nil
		rec := e.post(f)
		if rec.Code != 400 || errCode(t, rec) != "invalid_grant" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
		if e.seen != nil {
			t.Errorf("%s: reached entra", name)
		}
	}
}

func TestTokenEntraInvalidGrant(t *testing.T) {
	e := newTokenEnv(t)
	e.status, e.body = 400, `{"error":"invalid_grant","error_description":"AADSTS70000 secret detail"}`
	rt, _ := e.s.Seal("rt", rtData{ClientHash: s256(e.cid(t, "c1")), RT: "x"}, time.Hour)
	rec := e.post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {e.cid(t, "c1")}})
	if rec.Code != 400 || errCode(t, rec) != "invalid_grant" ||
		!strings.Contains(rec.Body.String(), "Microsoft token request failed: invalid_grant") ||
		strings.Contains(rec.Body.String(), "AADSTS") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestTokenUnknownClient(t *testing.T) {
	e := newTokenEnv(t)
	other, _ := NewSealer(bytes.Repeat([]byte{1}, 32))
	foreign, _ := other.Seal("client", client{}, time.Hour)
	expired, _ := e.s.Seal("client", client{}, -time.Minute)
	for name, id := range map[string]string{"foreign": foreign, "expired": expired, "plain": "c1"} {
		rec := e.post(e.codeForm(e.code(t, id, time.Minute), id))
		if rec.Code != 401 || errCode(t, rec) != "invalid_client" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestTokenEntraErrorClasses(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		body       string
		wantStatus int
		wantErr    string
	}{
		"interaction_required": {400, `{"error":"interaction_required"}`, 400, "invalid_grant"},
		"throttled":            {429, `{"error":"x"}`, 503, "temporarily_unavailable"},
		"upstream 5xx":         {502, `bad gateway`, 503, "temporarily_unavailable"},
		"invalid_client":       {401, `{"error":"invalid_client"}`, 500, "server_error"},
		"unauthorized_client":  {400, `{"error":"unauthorized_client"}`, 500, "server_error"},
		"garbage":              {200, `not json`, 500, "server_error"},
		"empty access token":   {200, `{"access_token":""}`, 500, "server_error"},
	} {
		e := newTokenEnv(t)
		e.status, e.body = tc.status, tc.body
		c := e.cid(t, "c1")
		rec := e.post(e.codeForm(e.code(t, c, time.Minute), c))
		if rec.Code != tc.wantStatus || errCode(t, rec) != tc.wantErr {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestTokenEntraDown(t *testing.T) {
	e := newTokenEnv(t)
	e.entra.Close()
	rec := e.post(e.codeForm(e.code(t, e.cid(t, "c1"), time.Minute), e.cid(t, "c1")))
	if rec.Code != 500 || errCode(t, rec) != "server_error" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestTokenBadRequests(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.post(url.Values{"grant_type": {"password"}, "client_id": {e.cid(t, "c1")}})
	if rec.Code != 400 || errCode(t, rec) != "unsupported_grant_type" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(`{"grant_type":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != 400 || errCode(t, rec) != "invalid_request" {
		t.Fatalf("json: %d %s", rec.Code, rec.Body)
	}
}
