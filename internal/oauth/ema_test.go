package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/ema"
	"github.com/pflege-de-labs/todo-mcp/internal/resource"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

type fakeExchanger struct {
	err            error
	assertion, cid string
}

func (f *fakeExchanger) Exchange(_ context.Context, assertion, clientID string) (string, string, error) {
	f.assertion, f.cid = assertion, clientID
	if f.err != nil {
		return "", "", f.err
	}
	return "oid-1", "sub-1", nil
}

func emaServer(t *testing.T, x Exchanger) (*http.ServeMux, *Sealer) {
	t.Helper()
	s, _ := NewSealer(make([]byte, 32))
	a, _ := ParseAllowlist([]string{"https://claude.ai/api/mcp/auth_callback", config.IDJAGRedirect})
	m, _, _ := telemetry.New()
	srv := NewServer(config.Config{BaseURL: base, TenantID: "tid", ClientID: "cid"}, s, a, http.DefaultClient, m)
	if x != nil {
		srv.EnableEMA(x)
	}
	mux := http.NewServeMux()
	srv.Register(mux)
	return mux, s
}

func jagClient(t *testing.T, s *Sealer, redirect string) string {
	t.Helper()
	id, err := s.Seal("client", client{Name: "Claude", RedirectURIs: []string{redirect}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func bearerGrant(mux http.Handler, cid string, extra url.Values) *httptest.ResponseRecorder {
	f := url.Values{"grant_type": {jwtBearer}, "assertion": {"A"}, "client_id": {cid}}
	for k, v := range extra {
		f[k] = v
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func grants(t *testing.T, mux http.Handler) []string {
	t.Helper()
	var m struct {
		Grants []string `json:"grant_types_supported"`
	}
	_ = json.Unmarshal(do(mux, "GET", "/.well-known/oauth-authorization-server", "").Body.Bytes(), &m)
	return m.Grants
}

func TestEMADisabledByDefault(t *testing.T) {
	mux, s := emaServer(t, nil)
	if slices.Contains(grants(t, mux), jwtBearer) {
		t.Fatal("jwt-bearer advertised while disabled")
	}
	rec := bearerGrant(mux, jagClient(t, s, config.IDJAGRedirect), nil)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "unsupported_grant_type") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestEMAGrantIssuesSealedToken(t *testing.T) {
	x := &fakeExchanger{}
	mux, s := emaServer(t, x)
	if !slices.Contains(grants(t, mux), jwtBearer) {
		t.Fatal("jwt-bearer not advertised")
	}
	cid := jagClient(t, s, config.IDJAGRedirect)
	rec := bearerGrant(mux, cid, url.Values{"resource": {"https://MCP.example.com:443/mcp/"}})
	var r map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &r)
	if rec.Code != 200 || r["refresh_token"] != nil || r["expires_in"] != float64(3600) || r["token_type"] != "Bearer" ||
		rec.Header().Get("Cache-Control") != "no-store" || x.assertion != "A" || x.cid != cid {
		t.Fatalf("%d %v %+v", rec.Code, r, x)
	}
	// The token verifies on /mcp as the resolved user, and only through the EMA verifier.
	never := func(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
		return nil, auth.ErrInvalidToken
	}
	ti, err := resource.EMAVerifier(s, never)(context.Background(), r["access_token"].(string), nil)
	if err != nil || resource.EMAUser(ti) != "oid-1" || ti.UserID != "oid-1" || !slices.Contains(ti.Scopes, "access") ||
		time.Until(ti.Expiration) < 59*time.Minute {
		t.Fatalf("%+v %v", ti, err)
	}
}

func TestEMAGrantRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		redirect string
		extra    url.Values
		status   int
		code     string
	}{
		"normal client":  {redirect: "https://claude.ai/api/mcp/auth_callback", status: 400, code: "unauthorized_client"},
		"other resource": {redirect: config.IDJAGRedirect, extra: url.Values{"resource": {"https://evil.example/mcp"}}, status: 400, code: "invalid_target"},
		"other path":     {redirect: config.IDJAGRedirect, extra: url.Values{"resource": {base + "/other"}}, status: 400, code: "invalid_target"},
		"bad assertion":  {err: &ema.Error{Code: "invalid_grant", Check: "aud", Desc: "aud"}, redirect: config.IDJAGRedirect, status: 400, code: "invalid_grant"},
		"not eligible":   {err: &ema.Error{Code: "access_denied", Check: "group", Desc: "not in group"}, redirect: config.IDJAGRedirect, status: 400, code: "access_denied"},
		"graph down":     {err: &ema.Error{Code: "server_error", Check: "lookup", Desc: "x"}, redirect: config.IDJAGRedirect, status: 500, code: "server_error"},
		"untyped error":  {err: context.DeadlineExceeded, redirect: config.IDJAGRedirect, status: 500, code: "server_error"},
	} {
		mux, s := emaServer(t, &fakeExchanger{err: tc.err})
		rec := bearerGrant(mux, jagClient(t, s, tc.redirect), tc.extra)
		var r map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &r)
		if rec.Code != tc.status || r["error"] != tc.code || r["access_token"] != "" {
			t.Errorf("%s: %d %v", name, rec.Code, r)
		}
	}
}

func TestSameResource(t *testing.T) {
	for a, want := range map[string]bool{
		base + "/mcp": true, base + "/mcp/": true, "https://MCP.EXAMPLE.COM/mcp": true, "https://mcp.example.com:443/mcp": true,
		"http://mcp.example.com/mcp": false, base + "/mcp?x=1": false, base + ":8443/mcp": false, "https://u@mcp.example.com/mcp": false,
		base + "/MCP": false, base: false,
	} {
		if sameResource(a, base+"/mcp") != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
}
