package graph

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
)

func TestAppTokenUsesEMAAppAndCaches(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = r.ParseForm()
		f := r.PostForm
		if r.URL.Path != "/t/oauth2/v2.0/token" || f.Get("grant_type") != "client_credentials" || f.Get("client_id") != "ec" ||
			f.Get("client_secret") != "es" || f.Get("scope") != "https://graph.microsoft.com/.default" {
			t.Errorf("bad request %s %v", r.URL.Path, f)
		}
		_, _ = w.Write([]byte(`{"access_token":"app","expires_in":3600}`))
	}))
	defer srv.Close()
	cfg := config.Config{TenantID: "t", ClientID: "c", ClientSecret: "s", EntraURL: srv.URL,
		EMA: config.EMA{ClientID: "ec", ClientSecret: "es"}}
	a := NewAppToken(cfg, srv.Client(), nil)
	for range 3 {
		if tok, err := a.Token(context.Background()); err != nil || tok != "app" {
			t.Fatalf("%q %v", tok, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("hits %d", hits.Load())
	}
}

func TestAppTokenError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"secret AADSTS"}`))
	}))
	defer srv.Close()
	a := NewAppToken(config.Config{TenantID: "t", EntraURL: srv.URL}, srv.Client(), nil)
	if _, err := a.Token(context.Background()); err == nil || err.Error() != "could not get an app-only Graph token (invalid_client)" {
		t.Fatal(err)
	}
}
