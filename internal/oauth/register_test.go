package oauth

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

const base = "https://mcp.example.com"

func newTestServer(t *testing.T) (*http.ServeMux, *Sealer) {
	t.Helper()
	s, err := NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseAllowlist([]string{"http://localhost:*", "https://claude.ai/api/mcp/auth_callback"})
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := telemetry.New()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{BaseURL: base, TenantID: "tid", ClientID: "cid", EntraURL: "https://login.microsoftonline.com"}
	mux := http.NewServeMux()
	NewServer(cfg, s, a, http.DefaultClient, m).Register(mux)
	return mux, s
}

func do(mux http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

func TestMetadata(t *testing.T) {
	mux, _ := newTestServer(t)
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		var prm struct {
			Resource string   `json:"resource"`
			AS       []string `json:"authorization_servers"`
		}
		rec := do(mux, "GET", p, "")
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &prm) != nil {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body)
		}
		if prm.Resource != base+"/mcp" || len(prm.AS) != 1 || prm.AS[0] != base {
			t.Errorf("%s: %+v", p, prm)
		}
	}
	var as map[string]any
	rec := do(mux, "GET", "/.well-known/oauth-authorization-server", "")
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &as) != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	want := map[string]any{
		"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
		"registration_endpoint": base + "/register", "jwks_uri": "https://login.microsoftonline.com/tid/discovery/v2.0/keys",
		"code_challenge_methods_supported":      []any{"S256"},
		"token_endpoint_auth_methods_supported": []any{"none"},
		"grant_types_supported":                 []any{"authorization_code", "refresh_token"},
		"response_types_supported":              []any{"code"},
		"scopes_supported":                      []any{"access"},
	}
	for k, v := range want {
		a, _ := json.Marshal(as[k])
		b, _ := json.Marshal(v)
		if string(a) != string(b) {
			t.Errorf("%s = %s, want %s", k, a, b)
		}
	}
}

func TestRegister(t *testing.T) {
	mux, s := newTestServer(t)
	rec := do(mux, "POST", "/register", `{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback","http://localhost:1234/cb"]}`)
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var resp struct {
		ClientID   string `json:"client_id"`
		AuthMethod string `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var c client
	if err := s.Open("client", resp.ClientID, &c); err != nil {
		t.Fatal(err)
	}
	if c.Name != "Claude" || len(c.RedirectURIs) != 2 || c.RedirectURIs[1] != "http://localhost:1234/cb" || resp.AuthMethod != "none" {
		t.Errorf("%+v %+v", c, resp)
	}
}

func TestRegisterLimits(t *testing.T) {
	mux, _ := newTestServer(t)
	uris := func(n int) string {
		u := make([]string, n)
		for i := range u {
			u[i] = `"http://localhost:1/cb"`
		}
		return strings.Join(u, ",")
	}
	for _, tc := range []struct{ name, body, code string }{
		{"no uris", `{"redirect_uris":[]}`, "invalid_redirect_uri"},
		{"6 uris", `{"redirect_uris":[` + uris(6) + `]}`, "invalid_redirect_uri"},
		{"long uri", `{"redirect_uris":["http://localhost:1/` + strings.Repeat("a", 513-19) + `"]}`, "invalid_redirect_uri"},
		{"not allowed", `{"redirect_uris":["https://evil.example/cb"]}`, "invalid_redirect_uri"},
		{"long name", `{"client_name":"` + strings.Repeat("n", 101) + `","redirect_uris":["http://localhost:1/cb"]}`, "invalid_client_metadata"},
		{"big body", `{"redirect_uris":["http://localhost:1/cb"],"pad":"` + strings.Repeat("n", 17<<10) + `"}`, "invalid_client_metadata"},
		{"bad json", `{`, "invalid_client_metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(mux, "POST", "/register", tc.body)
			var e struct{ Error string }
			_ = json.Unmarshal(rec.Body.Bytes(), &e)
			if rec.Code != 400 || e.Error != tc.code || rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%d %s", rec.Code, rec.Body)
			}
			if tc.name == "big body" && !strings.Contains(rec.Body.String(), "invalid or oversized JSON body") {
				t.Errorf("size limit not hit: %s", rec.Body)
			}
		})
	}
}

func TestRegisterBoundaries(t *testing.T) {
	mux, _ := newTestServer(t)
	for name, body := range map[string]string{
		"512-byte uri":  `{"redirect_uris":["http://localhost:1/` + strings.Repeat("a", 512-19) + `"]}`,
		"100-byte name": `{"client_name":"` + strings.Repeat("n", 100) + `","redirect_uris":["http://localhost:1/cb"]}`,
	} {
		if rec := do(mux, "POST", "/register", body); rec.Code != 201 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestFailedRequestsAreLogged(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	mux, s := newTestServer(t)

	do(mux, "POST", "/register", `{"client_name":"Evil","redirect_uris":["https://evil.example/cb"]}`)
	get(mux, authQuery("garbage", nil), "")
	req := httptest.NewRequest("POST", "/token", strings.NewReader(url.Values{"grant_type": {"authorization_code"},
		"client_id": {regClient(t, s, "x")}, "code": {"secret-code"}, "code_verifier": {"secret-verifier"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mux.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	for _, want := range []string{
		`"endpoint":"register","outcome":"invalid_redirect_uri"`, `"client_name":"Evil"`, `"redirect_uri":"https://evil.example/cb"`,
		`"endpoint":"authorize","outcome":"invalid_client"`, `"redirect_uri":"http://localhost:3000/cb"`,
		`"endpoint":"token","outcome":"invalid_grant"`, `"grant_type":"authorization_code"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret-") {
		t.Errorf("log leaks secrets:\n%s", out)
	}
}
