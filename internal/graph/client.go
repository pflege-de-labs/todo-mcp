package graph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

const (
	maxRetry    = 10 * time.Second
	maxResponse = 4 << 20
)

type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

type Client struct {
	base, token string
	user        string // Entra object id for app-only tokens; empty means the signed-in user (/me)
	hc          *http.Client
	m           *telemetry.Metrics
	sleep       func(context.Context, time.Duration) error
}

func NewClient(baseURL, token string, hc *http.Client, m *telemetry.Metrics) *Client {
	return &Client{base: strings.TrimRight(baseURL, "/"), token: token, hc: hc, m: m, sleep: sleepCtx}
}

// ForUser returns a copy that addresses user's data; app-only tokens cannot use /me.
func (c *Client) ForUser(oid string) *Client {
	cc := *c
	cc.user = oid
	return &cc
}

// Me is the path root of the user whose data the client reads and writes.
func (c *Client) Me() string {
	if c.user == "" {
		return "/me"
	}
	return "/users/" + url.PathEscape(c.user)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func RetryDelay(retryAfter string) time.Duration {
	s, err := strconv.ParseFloat(retryAfter, 64)
	if err != nil || s < 0 || s != s {
		return time.Second
	}
	return time.Duration(min(s, maxRetry.Seconds()) * float64(time.Second))
}

func ErrorMessage(status int, graphMsg, retryAfter string) string {
	detail := ""
	if graphMsg != "" {
		detail = ": " + graphMsg
	}
	switch {
	case status == 401:
		return "Microsoft Graph rejected the token (401). Sign in again: reconnect the MCP server in your client."
	case status == 403:
		return "Access denied (403): the app lacks consent for Tasks.ReadWrite, or your tenant requires admin consent. Sign in again or ask an admin to grant consent" + detail + "."
	case status == 404:
		return "Not found (404): the list, task or checklist item id does not exist" + detail + "."
	case status == 429:
		if retryAfter == "" {
			retryAfter = "a few"
		}
		return "Rate limited by Microsoft Graph (429), still throttled after one retry. Try again in " + retryAfter + " seconds."
	case status >= 500:
		return fmt.Sprintf("Microsoft Graph service error (%d). Try again later.", status)
	}
	return fmt.Sprintf("Microsoft Graph error %d%s.", status, detail)
}

// Do sends one request; path is relative to the base or an absolute nextLink under it.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	u := path
	if !strings.HasPrefix(path, "https://") && !strings.HasPrefix(path, "http://") {
		u = c.base + path
	}
	// nextLink comes from a response; never send the token anywhere else.
	if !strings.HasPrefix(u, c.base+"/") {
		return errors.New("refusing to call non-Graph URL")
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	res, err := c.send(ctx, method, u, payload)
	if err != nil {
		return err
	}
	if res.StatusCode == 429 {
		_ = res.Body.Close()
		if err := c.sleep(ctx, RetryDelay(res.Header.Get("Retry-After"))); err != nil {
			return err
		}
		if res, err = c.send(ctx, method, u, payload); err != nil {
			return err
		}
	}
	defer func() { _ = res.Body.Close() }()
	lr := io.LimitReader(res.Body, maxResponse)
	if res.StatusCode >= 300 {
		var e struct{ Error struct{ Message string } }
		_ = json.NewDecoder(lr).Decode(&e)
		slog.Info("graph error", "status", res.StatusCode, "msg", e.Error.Message)
		return &Error{res.StatusCode, ErrorMessage(res.StatusCode, e.Error.Message, res.Header.Get("Retry-After"))}
	}
	if res.StatusCode == 204 || out == nil {
		return nil
	}
	return json.NewDecoder(lr).Decode(out)
}

func (c *Client) send(ctx context.Context, method, u string, payload []byte) (*http.Response, error) {
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Prefer", `outlook.timezone="Europe/Berlin"`)
	start := time.Now()
	res, err := c.hc.Do(req)
	if c.m != nil {
		st := 0
		if res != nil {
			st = res.StatusCode
		}
		c.m.Upstream(ctx, "graph", st, time.Since(start))
	}
	return res, err
}

// All follows @odata.nextLink until limit items are collected; limit <= 0 is unlimited.
func All[T any](ctx context.Context, c *Client, path string, limit int) ([]T, error) {
	var out []T
	for next := path; next != "" && (limit <= 0 || len(out) < limit); {
		var page struct {
			Value []T    `json:"value"`
			Next  string `json:"@odata.nextLink"`
		}
		if err := c.Do(ctx, "GET", next, nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Value...)
		next = page.Next
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
