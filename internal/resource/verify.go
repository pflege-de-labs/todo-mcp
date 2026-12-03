// Package resource validates Entra v2 access tokens on the MCP endpoint.
package resource

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
)

func Verifier(cfg config.Config, kf jwt.Keyfunc) auth.TokenVerifier {
	p := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(cfg.Issuer()),
		jwt.WithAudience(cfg.ClientID), jwt.WithExpirationRequired(), jwt.WithLeeway(time.Minute))
	return func(_ context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
		claims := jwt.MapClaims{}
		if _, err := p.ParseWithClaims(raw, claims, kf); err != nil {
			slog.Debug("token rejected", "reason", err.Error())
			return nil, auth.ErrInvalidToken
		}
		scp, _ := claims["scp"].(string)
		tid, _ := claims["tid"].(string)
		oid, _ := claims["oid"].(string)
		if tid != cfg.TenantID || oid == "" {
			slog.Info("token rejected", "reason", "tid or oid claim")
			return nil, auth.ErrInvalidToken
		}
		exp, err := claims.GetExpirationTime()
		if err != nil || exp == nil {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{Scopes: strings.Fields(scp), Expiration: exp.Time, UserID: oid,
			Extra: map[string]any{"raw": raw}}, nil
	}
}

func Middleware(cfg config.Config, v auth.TokenVerifier) func(http.Handler) http.Handler {
	return auth.RequireBearerToken(v, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: cfg.BaseURL + "/.well-known/oauth-protected-resource",
		Scopes:              []string{"access"},
		ClockSkew:           time.Minute,
	})
}

func RawToken(ti *auth.TokenInfo) string {
	if ti == nil {
		return ""
	}
	s, _ := ti.Extra["raw"].(string)
	return s
}
