// Package graph exchanges caller tokens for Graph tokens and talks to Microsoft Graph.
package graph

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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

const minRemaining = 5 * time.Minute

type cached struct {
	token  string
	expiry time.Time
}

type OBO struct {
	cfg   config.Config
	hc    *http.Client
	m     *telemetry.Metrics
	mu    sync.Mutex
	cache map[string]cached
	sf    singleflight.Group
}

func NewOBO(cfg config.Config, hc *http.Client, m *telemetry.Metrics) *OBO {
	return &OBO{cfg: cfg, hc: hc, m: m, cache: map[string]cached{}}
}

func (o *OBO) Token(ctx context.Context, assertion string) (string, error) {
	h := sha256.Sum256([]byte(assertion))
	key := base64.RawURLEncoding.EncodeToString(h[:])
	if t, ok := o.lookup(key); ok {
		return t, nil
	}
	// The shared call outlives one caller's cancel but is bounded so a hung Entra cannot pin everyone.
	ch := o.sf.DoChan(key, func() (any, error) {
		if t, ok := o.lookup(key); ok {
			return t, nil
		}
		xctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return o.exchange(xctx, key, assertion)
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

func (o *OBO) lookup(key string) (string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	c, ok := o.cache[key]
	return c.token, ok && time.Until(c.expiry) > minRemaining
}

func (o *OBO) exchange(ctx context.Context, key, assertion string) (string, error) {
	v := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"client_id":           {o.cfg.ClientID},
		"client_secret":       {o.cfg.ClientSecret},
		"assertion":           {assertion},
		"scope":               {"https://graph.microsoft.com/Tasks.ReadWrite"},
		"requested_token_use": {"on_behalf_of"},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", o.cfg.EntraEndpoint("token"), strings.NewReader(v.Encode()))
	if err != nil {
		return "", fmt.Errorf("could not get a Microsoft Graph token (request)")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	start := time.Now()
	res, err := o.hc.Do(req)
	if err != nil {
		o.upstream(ctx, 0, start)
		slog.Warn("obo transport", "err", err)
		return "", fmt.Errorf("could not get a Microsoft Graph token (unreachable)")
	}
	defer func() { _ = res.Body.Close() }()
	o.upstream(ctx, res.StatusCode, start)
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Desc        string `json:"error_description"`
	}
	derr := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&t)
	if res.StatusCode != 200 || derr != nil || t.AccessToken == "" {
		if t.Error == "" {
			t.Error = fmt.Sprintf("http_%d", res.StatusCode)
		}
		slog.Warn("obo", "status", res.StatusCode, "error", t.Error, "desc", t.Desc, "decode_err", derr)
		return "", fmt.Errorf("could not get a Microsoft Graph token (%s)", t.Error)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	for k, c := range o.cache { // bounds memory without a janitor goroutine
		if !now.Before(c.expiry) {
			delete(o.cache, k)
		}
	}
	o.cache[key] = cached{t.AccessToken, now.Add(time.Duration(t.ExpiresIn) * time.Second)}
	return t.AccessToken, nil
}

func (o *OBO) upstream(ctx context.Context, status int, start time.Time) {
	if o.m != nil {
		o.m.Upstream(ctx, "entra_obo", status, time.Since(start))
	}
}
