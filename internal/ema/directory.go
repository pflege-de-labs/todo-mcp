package ema

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/pflege-de-labs/todo-mcp/internal/graph"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

// Directory maps an asserted email to one eligible Entra user.
type Directory struct {
	graphURL string
	app      *graph.AppToken
	hc       *http.Client
	m        *telemetry.Metrics
	domains  []string
	group    string
}

func NewDirectory(graphURL string, app *graph.AppToken, hc *http.Client, m *telemetry.Metrics, domains []string, group string) *Directory {
	return &Directory{graphURL: graphURL, app: app, hc: hc, m: m, domains: domains, group: group}
}

func deny(check, desc string) error { return &Error{Code: "access_denied", Check: check, Desc: desc} }

// Resolve returns the object id of the enabled member account with this email, if it is in the allowed group.
func (d *Directory) Resolve(ctx context.Context, email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if at < 1 || !slices.Contains(d.domains, email[at+1:]) {
		return "", deny("domain", "email domain is not allowed for automatic connection")
	}
	tok, err := d.app.Token(ctx)
	if err != nil {
		return "", &Error{Code: "server_error", Check: "app_token", Desc: err.Error()}
	}
	c := graph.NewClient(d.graphURL, tok, d.hc, d.m)
	lit := "'" + strings.ReplaceAll(email, "'", "''") + "'" // OData string literal
	q := url.Values{"$filter": {"mail eq " + lit + " or userPrincipalName eq " + lit},
		"$select": {"id,accountEnabled,userType"}}
	var users struct {
		Value []struct {
			ID             string `json:"id"`
			AccountEnabled bool   `json:"accountEnabled"`
			UserType       string `json:"userType"`
		} `json:"value"`
	}
	if err := c.Do(ctx, "GET", "/users?"+q.Encode(), nil, &users); err != nil {
		return "", graphErr("lookup", err)
	}
	if len(users.Value) != 1 {
		return "", deny("user", "no unique Microsoft account for this email")
	}
	u := users.Value[0]
	if !u.AccountEnabled || u.UserType != "Member" || u.ID == "" {
		return "", deny("user", "Microsoft account is disabled or not a member")
	}
	var groups struct {
		Value []string `json:"value"`
	}
	if err := c.Do(ctx, "POST", "/users/"+url.PathEscape(u.ID)+"/checkMemberGroups",
		map[string][]string{"groupIds": {d.group}}, &groups); err != nil {
		return "", graphErr("group", err)
	}
	if !slices.Contains(groups.Value, d.group) {
		return "", deny("group", "user is not in the group allowed for automatic connection")
	}
	return u.ID, nil
}

func graphErr(check string, err error) error {
	slog.Warn("ema directory", "check", check, "err", err)
	var ge *graph.Error
	if errors.As(err, &ge) && ge.Status == 403 {
		return &Error{Code: "server_error", Check: check, Desc: "the EMA app lacks Microsoft Graph permissions (see docs/claude-org-connect.md)"}
	}
	return &Error{Code: "server_error", Check: check, Desc: "Microsoft Graph lookup failed"}
}
