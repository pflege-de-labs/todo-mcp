package ema

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const aud = "https://mcp.example.com"

type fixture struct {
	v   *Verifier
	iss string
	key *ecdsa.PrivateKey
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := key.PublicKey.ECDH()
	b := pub.Bytes() // 0x04 || X || Y
	jwk := map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(b[1:33]), "y": base64.RawURLEncoding.EncodeToString(b[33:])}}}
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	iss := srv.URL + "/issuers/abc"
	mux.HandleFunc("/issuers/abc/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(jwk) })
	return fixture{v: NewVerifier(t.Context(), aud, []string{iss}, srv.Client()), iss: iss, key: key}
}

func (f fixture) claims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{"iss": f.iss, "sub": "s1", "email": "Alex@Example.com", "aud": []string{aud}, "client_id": "cid",
		"iat": now.Unix(), "exp": now.Add(45 * time.Second).Unix(), "jti": rand.Text()}
}

func (f fixture) sign(t *testing.T, c jwt.MapClaims, edit func(*jwt.Token)) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, c)
	tok.Header["typ"], tok.Header["kid"] = jagType, "k1"
	if edit != nil {
		edit(tok)
	}
	s, err := tok.SignedString(f.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func check(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Check
	}
	return "<" + err.Error() + ">"
}

func TestVerifyAccepts(t *testing.T) {
	f := newFixture(t)
	a, err := f.v.Verify(context.Background(), f.sign(t, f.claims(), nil), "cid")
	if err != nil || a.Sub != "s1" || a.Email != "Alex@Example.com" || a.Issuer != f.iss {
		t.Fatalf("%+v %v", a, err)
	}
	c := f.claims()
	c["aud"] = aud // a plain string is allowed too
	if _, err := f.v.Verify(context.Background(), f.sign(t, c, nil), "cid"); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejects(t *testing.T) {
	f := newFixture(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, tc := range map[string]struct {
		claims func(jwt.MapClaims)
		token  func(*jwt.Token)
		raw    func(string) string
		want   string
	}{
		"untrusted issuer":   {claims: func(c jwt.MapClaims) { c["iss"] = f.iss + "x" }, want: "issuer"},
		"issuer path prefix": {claims: func(c jwt.MapClaims) { c["iss"] = f.iss[:len(f.iss)-1] }, want: "issuer"},
		"wrong typ":          {token: func(tk *jwt.Token) { tk.Header["typ"] = "JWT" }, want: "typ"},
		"wrong aud":          {claims: func(c jwt.MapClaims) { c["aud"] = []string{"https://other"} }, want: "aud"},
		"two auds":           {claims: func(c jwt.MapClaims) { c["aud"] = []string{aud, "https://other"} }, want: "aud"},
		"client mismatch":    {claims: func(c jwt.MapClaims) { c["client_id"] = "other" }, want: "client_id"},
		"no sub":             {claims: func(c jwt.MapClaims) { delete(c, "sub") }, want: "sub"},
		"no email":           {claims: func(c jwt.MapClaims) { delete(c, "email") }, want: "email"},
		"no jti":             {claims: func(c jwt.MapClaims) { delete(c, "jti") }, want: "replay"},
		"expired":            {claims: func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }, want: "time"},
		"no exp":             {claims: func(c jwt.MapClaims) { delete(c, "exp") }, want: "time"},
		"future iat":         {claims: func(c jwt.MapClaims) { c["iat"] = time.Now().Add(5 * time.Minute).Unix() }, want: "time"},
		"tampered":           {raw: func(s string) string { return s[:len(s)-4] + "AAAA" }, want: "signature"},
		"not a jwt":          {raw: func(string) string { return "junk" }, want: "format"},
	} {
		c := f.claims()
		if tc.claims != nil {
			tc.claims(c)
		}
		raw := f.sign(t, c, tc.token)
		if tc.raw != nil {
			raw = tc.raw(raw)
		}
		if _, err := f.v.Verify(context.Background(), raw, "cid"); err == nil || check(err) != tc.want {
			t.Errorf("%s: want %s, got %v", name, tc.want, err)
		}
	}
	// Same kid, different key.
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, f.claims())
	tok.Header["typ"], tok.Header["kid"] = jagType, "k1"
	forged, _ := tok.SignedString(other)
	if _, err := f.v.Verify(context.Background(), forged, "cid"); check(err) != "signature" {
		t.Errorf("forged: %v", err)
	}
	// HS256 with the public key bytes as secret must never pass.
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, f.claims())
	hs.Header["typ"], hs.Header["kid"] = jagType, "k1"
	hraw, _ := hs.SignedString([]byte("secret"))
	if _, err := f.v.Verify(context.Background(), hraw, "cid"); check(err) != "signature" {
		t.Errorf("hs256: %v", err)
	}
}

func TestVerifyReplay(t *testing.T) {
	f := newFixture(t)
	c := f.claims()
	bad := f.sign(t, c, func(tk *jwt.Token) { tk.Header["typ"] = "JWT" })
	if _, err := f.v.Verify(context.Background(), bad, "cid"); check(err) != "typ" {
		t.Fatal(err)
	}
	good := f.sign(t, c, nil) // same jti: the rejected one must not have burned it
	if _, err := f.v.Verify(context.Background(), good, "cid"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Verify(context.Background(), good, "cid"); check(err) != "replay" {
		t.Fatalf("replay accepted: %v", err)
	}
}

func TestVerifyDiscoveryMismatch(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	iss := srv.URL + "/issuers/abc"
	mux.HandleFunc("/issuers/abc/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss + "/evil", "jwks_uri": srv.URL + "/jwks"})
	})
	f := newFixture(t)
	f.v = NewVerifier(t.Context(), aud, []string{iss}, srv.Client())
	f.iss = iss
	if _, err := f.v.Verify(context.Background(), f.sign(t, f.claims(), nil), "cid"); check(err) != "keys" {
		t.Fatal(err)
	}
}
