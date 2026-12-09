// Package ema verifies Claude-issued identity assertions (ID-JAG) and maps them to Entra users.
// Design and risks: docs/claude-org-connect.md.
package ema

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

const (
	skew    = time.Minute
	jagType = "oauth-id-jag+jwt"
)

// Error is a rejected exchange; Code is the OAuth error, Check names the failed step for logs.
type Error struct{ Code, Check, Desc string }

func (e *Error) Error() string { return e.Check + ": " + e.Desc }

func reject(check, desc string) error { return &Error{Code: "invalid_grant", Check: check, Desc: desc} }

// Assertion is what a verified ID-JAG tells us.
type Assertion struct{ Issuer, Sub, Email string }

type claims struct {
	jwt.RegisteredClaims
	ClientID string `json:"client_id"`
	Email    string `json:"email"`
}

type issuer struct {
	mu sync.Mutex
	kf keyfunc.Keyfunc
}

// Verifier checks assertions from a fixed set of trusted issuers.
type Verifier struct {
	ctx     context.Context // bounds the JWKS refresh goroutines
	aud     string
	hc      *http.Client
	issuers map[string]*issuer
	now     func() time.Time
	mu      sync.Mutex
	seen    map[string]time.Time // iss+jti → forget after
}

func NewVerifier(ctx context.Context, audience string, trusted []string, hc *http.Client) *Verifier {
	v := &Verifier{ctx: ctx, aud: audience, hc: hc, issuers: map[string]*issuer{}, now: time.Now, seen: map[string]time.Time{}}
	for _, i := range trusted {
		v.issuers[i] = &issuer{}
	}
	return v
}

// Verify applies the checks of Claude's EMA guide in its order; replay is checked last so a rejected assertion is not burned.
func (v *Verifier) Verify(ctx context.Context, raw, clientID string) (Assertion, error) {
	var c claims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &c); err != nil {
		return Assertion{}, reject("format", "assertion is not a JWT")
	}
	issURL := c.Issuer
	iss, ok := v.issuers[issURL]
	if !ok {
		return Assertion{}, reject("issuer", "issuer is not trusted")
	}
	kf, err := v.keys(ctx, issURL, iss)
	if err != nil {
		slog.Warn("ema keys", "issuer", issURL, "err", err)
		return Assertion{}, &Error{Code: "server_error", Check: "keys", Desc: "cannot load the issuer's keys"}
	}
	c = claims{}
	tok, err := jwt.NewParser(jwt.WithValidMethods([]string{"ES256", "RS256"}), jwt.WithIssuer(issURL),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(skew), jwt.WithTimeFunc(v.now)).
		ParseWithClaims(raw, &c, kf.Keyfunc)
	switch {
	case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrTokenUnverifiable), errors.Is(err, jwt.ErrTokenMalformed):
		return Assertion{}, reject("signature", "signature invalid")
	case errors.Is(err, jwt.ErrTokenExpired), errors.Is(err, jwt.ErrTokenUsedBeforeIssued), errors.Is(err, jwt.ErrTokenNotValidYet), errors.Is(err, jwt.ErrTokenRequiredClaimMissing):
		return Assertion{}, reject("time", "assertion expired or not yet valid")
	case err != nil:
		return Assertion{}, reject("signature", "assertion invalid")
	}
	if typ, _ := tok.Header["typ"].(string); !strings.EqualFold(typ, jagType) {
		return Assertion{}, reject("typ", "typ must be "+jagType)
	}
	if len(c.Audience) != 1 || c.Audience[0] != v.aud {
		return Assertion{}, reject("aud", "aud must be "+v.aud)
	}
	if c.ClientID == "" || c.ClientID != clientID {
		return Assertion{}, reject("client_id", "client_id claim does not match the request")
	}
	if c.Subject == "" {
		return Assertion{}, reject("sub", "sub missing")
	}
	if c.Email == "" {
		return Assertion{}, reject("email", "email missing")
	}
	if c.ID == "" {
		return Assertion{}, reject("replay", "jti missing")
	}
	if !v.first(c.Issuer+" "+c.ID, c.ExpiresAt.Add(skew)) {
		return Assertion{}, reject("replay", "assertion already used")
	}
	return Assertion{Issuer: c.Issuer, Sub: c.Subject, Email: c.Email}, nil
}

// first records key and reports whether it was new.
// shortcut: memory per pod, so replay is only caught within one replica; run one replica or add a shared store.
func (v *Verifier) first(key string, until time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	for k, t := range v.seen {
		if now.After(t) {
			delete(v.seen, k)
		}
	}
	if _, dup := v.seen[key]; dup {
		return false
	}
	v.seen[key] = until
	return true
}

// keys discovers the issuer's JWKS once; a failure is retried on the next assertion.
func (v *Verifier) keys(ctx context.Context, iss string, i *issuer) (keyfunc.Keyfunc, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.kf != nil {
		return i.kf, nil
	}
	jwks, err := v.discover(ctx, iss)
	if err != nil {
		return nil, err
	}
	kf, err := keyfunc.NewDefaultOverrideCtx(v.ctx, []string{jwks}, keyfunc.Override{Client: v.hc})
	if err != nil {
		return nil, err
	}
	i.kf = kf
	return kf, nil
}

func (v *Verifier) discover(ctx context.Context, iss string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", iss+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", err
	}
	res, err := v.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	var d struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&d) != nil {
		return "", fmt.Errorf("discovery for %s: status %d", iss, res.StatusCode)
	}
	u, err := url.Parse(d.JWKSURI)
	if d.Issuer != iss || err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("discovery for %s: issuer or jwks_uri invalid", iss)
	}
	return d.JWKSURI, nil
}
