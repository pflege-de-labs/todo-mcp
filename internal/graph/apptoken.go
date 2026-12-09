package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
	"golang.org/x/sync/singleflight"
)

// AppToken holds the app-only Graph token of the EMA app; it reaches every user's data, so callers must pick the user.
type AppToken struct {
	cfg config.Config
	hc  *http.Client
	m   *telemetry.Metrics
	mu  sync.Mutex
	tok cached
	sf  singleflight.Group
}

func NewAppToken(cfg config.Config, hc *http.Client, m *telemetry.Metrics) *AppToken {
	return &AppToken{cfg: cfg, hc: hc, m: m}
}

func (a *AppToken) Token(ctx context.Context) (string, error) {
	if t, ok := a.lookup(); ok {
		return t, nil
	}
	ch := a.sf.DoChan("app", func() (any, error) {
		if t, ok := a.lookup(); ok {
			return t, nil
		}
		xctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return a.fetch(xctx)
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return "", r.Err
		}
		return r.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (a *AppToken) lookup() (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tok.token, a.tok.token != "" && time.Until(a.tok.expiry) > minRemaining
}

func (a *AppToken) fetch(ctx context.Context) (string, error) {
	v := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {a.cfg.EMA.ClientID},
		"client_secret": {a.cfg.EMA.ClientSecret},
		"scope":         {"https://graph.microsoft.com/.default"},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.cfg.EntraEndpoint("token"), strings.NewReader(v.Encode()))
	if err != nil {
		return "", fmt.Errorf("could not get an app-only Graph token (request)")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	start := time.Now()
	res, err := a.hc.Do(req)
	st := 0
	if res != nil {
		st = res.StatusCode
	}
	if a.m != nil {
		a.m.Upstream(ctx, "entra_app", st, time.Since(start))
	}
	if err != nil {
		slog.Warn("app token transport", "err", err)
		return "", fmt.Errorf("could not get an app-only Graph token (unreachable)")
	}
	defer func() { _ = res.Body.Close() }()
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Desc        string `json:"error_description"`
	}
	derr := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&t)
	if res.StatusCode != 200 || derr != nil || t.AccessToken == "" {
		slog.Warn("app token", "status", res.StatusCode, "error", t.Error, "desc", t.Desc, "decode_err", derr)
		return "", fmt.Errorf("could not get an app-only Graph token (%s)", t.Error)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tok = cached{t.AccessToken, time.Now().Add(time.Duration(t.ExpiresIn) * time.Second)}
	return t.AccessToken, nil
}
