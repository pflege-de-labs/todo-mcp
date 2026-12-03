package resource

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
)

var cfg = config.Config{BaseURL: "https://mcp.example", TenantID: "tid1", ClientID: "cid1", EntraURL: "https://login.microsoftonline.com"}

func key(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func claims(over map[string]any) jwt.MapClaims {
	c := jwt.MapClaims{"iss": cfg.Issuer(), "aud": cfg.ClientID, "tid": cfg.TenantID, "oid": "user1", "scp": "access", "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func sign(t *testing.T, m jwt.SigningMethod, k any, c jwt.MapClaims) string {
	s, err := jwt.NewWithClaims(m, c).SignedString(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifier(t *testing.T) {
	k := key(t)
	v := Verifier(cfg, func(*jwt.Token) (any, error) { return &k.PublicKey, nil })
	ti, err := v(t.Context(), sign(t, jwt.SigningMethodRS256, k, claims(nil)), nil)
	if err != nil || ti.UserID != "user1" || len(ti.Scopes) != 1 || ti.Scopes[0] != "access" || RawToken(ti) == "" {
		t.Fatalf("valid: %+v %v", ti, err)
	}
	bad := map[string]string{
		"aud":     sign(t, jwt.SigningMethodRS256, k, claims(map[string]any{"aud": "other"})),
		"iss":     sign(t, jwt.SigningMethodRS256, k, claims(map[string]any{"iss": "https://evil"})),
		"tid":     sign(t, jwt.SigningMethodRS256, k, claims(map[string]any{"tid": "other"})),
		"expired": sign(t, jwt.SigningMethodRS256, k, claims(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})),
		"no exp":  sign(t, jwt.SigningMethodRS256, k, claims(map[string]any{"exp": nil})),
		"no oid":  sign(t, jwt.SigningMethodRS256, k, claims(map[string]any{"oid": nil})),
		"HS256":   sign(t, jwt.SigningMethodHS256, []byte("secret"), claims(nil)),
		"other":   sign(t, jwt.SigningMethodRS256, key(t), claims(nil)),
		"garbage": "x.y.z",
	}
	for name, tok := range bad {
		if _, err := v(t.Context(), tok, nil); !errors.Is(err, auth.ErrInvalidToken) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestMiddlewareChallenge(t *testing.T) {
	k := key(t)
	v := Verifier(cfg, func(*jwt.Token) (any, error) { return &k.PublicKey, nil })
	h := Middleware(cfg, v)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	do := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/mcp", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do("")
	if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `resource_metadata="https://mcp.example/.well-known/oauth-protected-resource"`) {
		t.Fatalf("no token: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	if w := do(sign(t, jwt.SigningMethodRS256, k, claims(map[string]any{"scp": "other"}))); w.Code != 403 {
		t.Fatalf("no scope: %d", w.Code)
	}
	if w := do(sign(t, jwt.SigningMethodRS256, k, claims(nil))); w.Code != 204 {
		t.Fatalf("ok: %d", w.Code)
	}
}
