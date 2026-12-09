package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	tenant    = "tenant1"
	clientID  = "client1"
	secret    = "s3cret"
	emaClient = "ema1" // the separate app-only registration
	emaSecret = "ema-s3cret"
)

type fakeEntra struct {
	srv        *httptest.Server
	key        *rsa.PrivateKey
	mu         sync.Mutex
	codes      map[string]string // code -> recorded PKCE challenge
	accessToks map[string]bool
	graphToks  map[string]bool
	n          int
}

func newFakeEntra(t *testing.T) *fakeEntra {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEntra{key: key, codes: map[string]string{}, accessToks: map[string]bool{}, graphToks: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+tenant+"/discovery/v2.0/keys", f.jwks)
	mux.HandleFunc("POST /"+tenant+"/oauth2/v2.0/token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEntra) jwks(w http.ResponseWriter, _ *http.Request) {
	b64 := base64.RawURLEncoding.EncodeToString
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
		"n": b64(f.key.N.Bytes()), "e": b64([]byte{1, 0, 1}),
	}}})
}

// issue must be called with f.mu held.
func (f *fakeEntra) issue() string {
	f.n++
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"aud": clientID, "iss": f.srv.URL + "/" + tenant + "/v2.0", "tid": tenant,
		"oid": "user1", "scp": "access", "jti": fmt.Sprint(f.n), "exp": time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(f.key)
	if err != nil {
		panic(err)
	}
	f.accessToks[s] = true
	return s
}

// authorize plays the browser at Entra: records the PKCE challenge and returns a code.
func (f *fakeEntra) authorize(t *testing.T, location string) (code, state string) {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || u.Host != f.srv.Listener.Addr().String() {
		t.Fatalf("consent did not redirect to fake entra: %q", location)
	}
	if got, want := u.Query().Get("scope"), "api://"+clientID+"/access offline_access openid"; got != want || u.Query().Has("resource") {
		t.Fatalf("client scope/resource leaked to entra: %q resource=%v", got, u.Query().Has("resource"))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	code = fmt.Sprintf("entra-code-%d", f.n)
	f.codes[code] = u.Query().Get("code_challenge") + "|" + u.Query().Get("redirect_uri")
	return code, u.Query().Get("state")
}

func (f *fakeEntra) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	bad := func(code string) {
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	form := r.PostForm
	out := map[string]any{"expires_in": 3600}
	if form.Get("grant_type") == "client_credentials" {
		if form.Get("client_id") != emaClient || form.Get("client_secret") != emaSecret || form.Get("scope") != "https://graph.microsoft.com/.default" {
			bad("invalid_client")
			return
		}
		g := fmt.Sprintf("app-token-%d", len(f.graphToks))
		f.graphToks[g] = true
		out["access_token"] = g
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	if form.Has("resource") || form.Get("client_id") != clientID || form.Get("client_secret") != secret {
		bad("invalid_request")
		return
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		rec, ok := f.codes[form.Get("code")]
		delete(f.codes, form.Get("code")) // single use
		chal, redirect, _ := strings.Cut(rec, "|")
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != chal || form.Get("redirect_uri") != redirect {
			bad("invalid_grant")
			return
		}
		out["refresh_token"] = "entra-rt"
		out["access_token"] = f.issue()
	case "refresh_token":
		if form.Get("refresh_token") != "entra-rt" {
			bad("invalid_grant")
			return
		}
		out["access_token"] = f.issue()
	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		if !f.accessToks[form.Get("assertion")] || form.Get("requested_token_use") != "on_behalf_of" ||
			form.Get("scope") != "https://graph.microsoft.com/Tasks.ReadWrite" {
			bad("invalid_grant")
			return
		}
		g := fmt.Sprintf("graph-token-%d", len(f.graphToks))
		f.graphToks[g] = true
		out["access_token"] = g
	default:
		bad("unsupported_grant_type")
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeEntra) isGraphToken(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.graphToks[s]
}

func newFakeGraph(t *testing.T, e *fakeEntra) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1.0/me/todo/lists", func(w http.ResponseWriter, r *http.Request) {
		if !e.isGraphToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) {
			w.WriteHeader(401)
			return
		}
		_, _ = fmt.Fprint(w, `{"value":[{"id":"1","displayName":"Tasks","wellknownListName":"defaultList"}]}`)
	})
	mux.HandleFunc("GET /v1.0/users/{id}/todo/lists", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer app-token-") || !e.isGraphToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) {
			w.WriteHeader(401)
			return
		}
		if r.PathValue("id") != "user1" {
			_, _ = fmt.Fprint(w, `{"value":[{"id":"9","displayName":"Someone else's"}]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"value":[{"id":"1","displayName":"Tasks","wellknownListName":"defaultList"}]}`)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}
