package ema

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/graph"
)

type fakeDir struct {
	users   string // JSON array returned by /users
	groups  string // JSON array returned by checkMemberGroups
	filters []string
	calls   int
}

func (fd *fakeDir) dir(t *testing.T) *Directory {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /t/oauth2/v2.0/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"app","expires_in":3600}`))
	})
	mux.HandleFunc("GET /v1.0/users", func(w http.ResponseWriter, r *http.Request) {
		fd.calls++
		if r.Header.Get("Authorization") != "Bearer app" || r.URL.Query().Get("$select") != "id,accountEnabled,userType" {
			t.Errorf("bad lookup %v %v", r.Header, r.URL.Query())
		}
		fd.filters = append(fd.filters, r.URL.Query().Get("$filter"))
		_, _ = w.Write([]byte(`{"value":` + fd.users + `}`))
	})
	mux.HandleFunc("POST /v1.0/users/{id}/checkMemberGroups", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ GroupIDs []string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if r.PathValue("id") != "oid1" || len(b.GroupIDs) != 1 || b.GroupIDs[0] != "g1" {
			t.Errorf("bad group check %s %v", r.PathValue("id"), b)
		}
		_, _ = w.Write([]byte(`{"value":` + fd.groups + `}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	app := graph.NewAppToken(config.Config{TenantID: "t", EntraURL: srv.URL}, srv.Client(), nil)
	return NewDirectory(srv.URL+"/v1.0", app, srv.Client(), nil, []string{"example.com"}, "g1")
}

const member = `[{"id":"oid1","accountEnabled":true,"userType":"Member"}]`

func TestResolve(t *testing.T) {
	fd := &fakeDir{users: member, groups: `["g1"]`}
	oid, err := fd.dir(t).Resolve(context.Background(), " Alex@Example.COM ")
	if err != nil || oid != "oid1" {
		t.Fatalf("%q %v", oid, err)
	}
	if fd.filters[0] != "mail eq 'alex@example.com' or userPrincipalName eq 'alex@example.com'" {
		t.Fatalf("filter %q", fd.filters[0])
	}
}

func TestResolveEscapesQuote(t *testing.T) {
	fd := &fakeDir{users: `[]`, groups: `[]`}
	_, _ = fd.dir(t).Resolve(context.Background(), "o'brien@example.com")
	if !strings.HasPrefix(fd.filters[0], "mail eq 'o''brien@example.com'") {
		t.Fatalf("filter %q", fd.filters[0])
	}
}

func TestResolveDenies(t *testing.T) {
	for name, tc := range map[string]struct {
		email, users, groups, want string
	}{
		"other domain":   {"a@evil.com", member, `["g1"]`, "domain"},
		"subdomain":      {"a@x.example.com", member, `["g1"]`, "domain"},
		"suffix trick":   {"a@evilexample.com", member, `["g1"]`, "domain"},
		"no at":          {"example.com", member, `["g1"]`, "domain"},
		"no user":        {"a@example.com", `[]`, `["g1"]`, "user"},
		"ambiguous":      {"a@example.com", `[` + member[1:len(member)-1] + `,` + member[1:len(member)-1] + `]`, `["g1"]`, "user"},
		"disabled":       {"a@example.com", `[{"id":"oid1","accountEnabled":false,"userType":"Member"}]`, `["g1"]`, "user"},
		"guest":          {"a@example.com", `[{"id":"oid1","accountEnabled":true,"userType":"Guest"}]`, `["g1"]`, "user"},
		"not in group":   {"a@example.com", member, `[]`, "group"},
		"other group id": {"a@example.com", member, `["g2"]`, "group"},
	} {
		fd := &fakeDir{users: tc.users, groups: tc.groups}
		oid, err := fd.dir(t).Resolve(context.Background(), tc.email)
		if err == nil || check(err) != tc.want || oid != "" {
			t.Errorf("%s: want %s, got %q %v", name, tc.want, oid, err)
		}
		if tc.want == "domain" && fd.calls != 0 {
			t.Errorf("%s: Graph called for a foreign domain", name)
		}
	}
}
