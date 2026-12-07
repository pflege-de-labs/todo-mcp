package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
)

const (
	baseURL  = "https://mcp.example.com"
	cbURI    = "http://localhost:3000/cb"
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

func testCfg(e *fakeEntra, g *httptest.Server) config.Config {
	return config.Config{BaseURL: baseURL, TenantID: tenant, ClientID: clientID, ClientSecret: secret,
		StateKey: make([]byte, 32), AllowedRedirects: []string{"http://localhost:*"},
		EntraURL: e.srv.URL, GraphURL: g.URL + "/v1.0"}
}

func newApp(t *testing.T, cfg config.Config) *App {
	t.Helper()
	a, err := New(t.Context(), cfg, http.DefaultClient, "test")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func do(h http.Handler, method, target string, hdr map[string]string, form url.Values, body string) *httptest.ResponseRecorder {
	if form != nil {
		body = form.Encode()
		hdr = map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": hdr["Origin"], "Cookie": hdr["Cookie"]}
	}
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range hdr {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// flow plays the browser: register+authorize on a, consent+callback+token on b.
func flow(t *testing.T, e *fakeEntra, a, b http.Handler) (tokenForm url.Values, tok map[string]any) {
	t.Helper()
	rec := do(a, "POST", "/register", map[string]string{"Content-Type": "application/json"}, nil,
		`{"client_name":"e2e","redirect_uris":["`+cbURI+`"]}`)
	var reg map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &reg); err != nil || rec.Code != 201 {
		t.Fatalf("register %d %s", rec.Code, rec.Body)
	}
	cid := reg["client_id"].(string)
	sum := sha256.Sum256([]byte(verifier))
	chal := base64.RawURLEncoding.EncodeToString(sum[:])
	rec = do(a, "GET", "/authorize?"+url.Values{"client_id": {cid}, "redirect_uri": {cbURI}, "response_type": {"code"},
		"code_challenge": {chal}, "code_challenge_method": {"S256"}, "state": {"cs"},
		"scope": {"foo"}, "resource": {"https://evil"}}.Encode(), nil, nil, "")
	if rec.Code != 200 {
		t.Fatalf("authorize %d %s", rec.Code, rec.Body)
	}
	ck := rec.Result().Cookies()[0]
	cookie := ck.Name + "=" + ck.Value
	html := rec.Body.String()
	tx := html[strings.Index(html, `name="tx" value="`)+len(`name="tx" value="`):]
	tx = tx[:strings.Index(tx, `"`)]
	rec = do(b, "POST", "/authorize", map[string]string{"Origin": baseURL, "Cookie": cookie}, url.Values{"tx": {tx}}, "")
	if rec.Code != 302 {
		t.Fatalf("consent %d %s", rec.Code, rec.Body)
	}
	ec, state := e.authorize(t, rec.Header().Get("Location"))
	rec = do(b, "GET", "/oauth/callback?"+url.Values{"code": {ec}, "state": {state}}.Encode(), map[string]string{"Cookie": cookie}, nil, "")
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 302 || loc.Query().Get("code") == "" || loc.Query().Get("state") != "cs" {
		t.Fatalf("callback %d %v", rec.Code, rec.Header())
	}
	tokenForm = url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {cid},
		"redirect_uri": {cbURI}, "code_verifier": {verifier}, "resource": {"https://evil"}}
	rec = do(b, "POST", "/token", nil, tokenForm, "")
	if rec.Code != 200 {
		t.Fatalf("token %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	return tokenForm, tok
}

type bearer struct{ tok string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)
	return http.DefaultTransport.RoundTrip(r)
}

func listLists(t *testing.T, url, tok string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: url + "/mcp", HTTPClient: &http.Client{Transport: bearer{tok}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "todo_list_lists"})
	if err != nil || res.IsError {
		t.Fatalf("call %v %+v", err, res)
	}
	return res.Content[0].(*mcp.TextContent).Text
}

const wantLists = `[{"id":"1","displayName":"Tasks","wellknownListName":"defaultList"}]`

func setup(t *testing.T) (*fakeEntra, config.Config) {
	e := newFakeEntra(t)
	return e, testCfg(e, newFakeGraph(t, e))
}

func TestEndToEnd(t *testing.T) {
	e, cfg := setup(t)
	a := newApp(t, cfg)
	srv := httptest.NewServer(a.Handler)
	t.Cleanup(srv.Close)
	if rec := do(a.Handler, "POST", "/mcp", map[string]string{"Content-Type": "application/json"}, nil, `{}`); rec.Code != 401 {
		t.Fatalf("unauth %d", rec.Code)
	}
	form, tok := flow(t, e, a.Handler, a.Handler)
	if got := listLists(t, srv.URL, tok["access_token"].(string)); got != wantLists {
		t.Fatalf("lists %s", got)
	}
	rec := do(a.Handler, "POST", "/token", nil, url.Values{"grant_type": {"refresh_token"},
		"refresh_token": {tok["refresh_token"].(string)}, "client_id": {form.Get("client_id")}}, "")
	var r2 map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &r2)
	if rec.Code != 200 || r2["access_token"] == tok["access_token"] {
		t.Fatalf("refresh %d %s", rec.Code, rec.Body)
	}
	if got := listLists(t, srv.URL, r2["access_token"].(string)); got != wantLists {
		t.Fatalf("lists after refresh %s", got)
	}
}

func TestEndToEndAcrossReplicas(t *testing.T) {
	e, cfg := setup(t)
	a, b := newApp(t, cfg), newApp(t, cfg)
	srvB := httptest.NewServer(b.Handler)
	t.Cleanup(srvB.Close)
	_, tok := flow(t, e, a.Handler, b.Handler)
	if got := listLists(t, srvB.URL, tok["access_token"].(string)); got != wantLists {
		t.Fatalf("lists %s", got)
	}
}

func TestEndToEndCodeReplay(t *testing.T) {
	e, cfg := setup(t)
	a := newApp(t, cfg)
	form, _ := flow(t, e, a.Handler, a.Handler)
	rec := do(a.Handler, "POST", "/token", nil, form, "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid_grant") {
		t.Fatalf("replay %d %s", rec.Code, rec.Body)
	}
}

func TestProbes(t *testing.T) {
	_, cfg := setup(t)
	a := newApp(t, cfg)
	for _, p := range []string{"/livez", "/readyz"} {
		if rec := do(a.Handler, "GET", p, nil, nil, ""); rec.Code != 200 {
			t.Errorf("%s %d", p, rec.Code)
		}
	}
	if !a.Ready() {
		t.Error("not ready")
	}
	if rec := do(a.Handler, "GET", "/metrics", nil, nil, ""); rec.Code == 200 {
		t.Error("metrics exposed on main mux")
	}
	if rec := do(a.Metrics, "GET", "/metrics", nil, nil, ""); rec.Code != 200 {
		t.Errorf("metrics handler %d", rec.Code)
	}
}

func TestNotReadyWithoutJWKS(t *testing.T) {
	e, cfg := setup(t)
	e.srv.Close()
	a := newApp(t, cfg)
	if rec := do(a.Handler, "GET", "/readyz", nil, nil, ""); rec.Code != 503 || a.Ready() {
		t.Fatalf("readyz %d", rec.Code)
	}
}
