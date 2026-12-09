// Package config loads server settings from the environment.
package config

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

type Config struct {
	BaseURL, TenantID, ClientID, ClientSecret string
	StateKey                                  []byte
	AllowedRedirects                          []string
	Addr, MetricsAddr                         string
	EMA                                       EMA
	// Not from env; tests point these at fakes.
	EntraURL, GraphURL string
}

// EMA configures Claude's org-wide automatic connection (Enterprise Managed Auth); see docs/claude-org-connect.md.
type EMA struct {
	Enabled                bool
	Issuers, Domains       []string
	GroupID                string
	ClientID, ClientSecret string // separate app with application permissions
}

const (
	emaIssuerPrefix = "https://identity.anthropic.com/issuers/"
	// IDJAGRedirect is the redirect URI Claude registers for EMA; it never receives a code.
	IDJAGRedirect = "https://claude.ai/idjag-noop"
)

var defaultRedirects = []string{"http://localhost:*", "http://127.0.0.1:*", "https://claude.ai/api/mcp/auth_callback"}

func Load(getenv func(string) string) (Config, error) {
	c := Config{
		EntraURL: "https://login.microsoftonline.com",
		GraphURL: "https://graph.microsoft.com/v1.0",
	}
	req := map[string]*string{
		"BASE_URL": &c.BaseURL, "TENANT_ID": &c.TenantID,
		"CLIENT_ID": &c.ClientID, "CLIENT_SECRET": &c.ClientSecret,
	}
	for _, k := range []string{"BASE_URL", "TENANT_ID", "CLIENT_ID", "CLIENT_SECRET"} {
		if *req[k] = strings.TrimSpace(getenv(k)); *req[k] == "" {
			return Config{}, fmt.Errorf("%s is required", k)
		}
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "localhost")) {
		return Config{}, fmt.Errorf("BASE_URL must be an https URL (http only for localhost)")
	}
	switch {
	case u.User != nil:
		return Config{}, fmt.Errorf("BASE_URL must not contain userinfo")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(c.BaseURL, "#"):
		return Config{}, fmt.Errorf("BASE_URL must not contain a query or fragment")
	case u.Path != "" || u.RawPath != "":
		return Config{}, fmt.Errorf("BASE_URL must not contain a path")
	case u.Host != strings.ToLower(u.Host):
		return Config{}, fmt.Errorf("BASE_URL host must be lowercase")
	case (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80"):
		return Config{}, fmt.Errorf("BASE_URL must not include the default port")
	}

	raw := strings.TrimSpace(getenv("STATE_KEY"))
	if raw == "" {
		return Config{}, fmt.Errorf("STATE_KEY is required")
	}
	if c.StateKey, err = base64.StdEncoding.DecodeString(raw); err != nil || len(c.StateKey) != 32 {
		return Config{}, fmt.Errorf("STATE_KEY must be standard base64 of 32 bytes")
	}

	c.AllowedRedirects = defaultRedirects
	if v := getenv("ALLOWED_REDIRECT_URIS"); strings.TrimSpace(v) != "" {
		c.AllowedRedirects = nil
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				c.AllowedRedirects = append(c.AllowedRedirects, p)
			}
		}
	}

	if c.EMA, err = loadEMA(getenv); err != nil {
		return Config{}, err
	}
	if c.EMA.Enabled {
		c.AllowedRedirects = append(c.AllowedRedirects, IDJAGRedirect)
	}

	c.Addr, c.MetricsAddr = getenv("ADDR"), getenv("METRICS_ADDR")
	if c.Addr == "" {
		c.Addr = ":8080"
	}
	if c.MetricsAddr == "" {
		c.MetricsAddr = ":9090"
	}
	return c, nil
}

func list(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadEMA(getenv func(string) string) (EMA, error) {
	switch v := strings.TrimSpace(getenv("EMA_ENABLED")); v {
	case "", "false":
		return EMA{}, nil
	case "true":
	default:
		return EMA{}, fmt.Errorf("EMA_ENABLED must be true or false")
	}
	e := EMA{Enabled: true, Issuers: list(getenv("EMA_TRUSTED_ISSUERS")), Domains: list(strings.ToLower(getenv("EMA_EMAIL_DOMAINS"))),
		GroupID: strings.TrimSpace(getenv("EMA_GROUP_ID")), ClientID: strings.TrimSpace(getenv("EMA_CLIENT_ID")),
		ClientSecret: strings.TrimSpace(getenv("EMA_CLIENT_SECRET"))}
	for k, v := range map[string]string{"EMA_GROUP_ID": e.GroupID, "EMA_CLIENT_ID": e.ClientID, "EMA_CLIENT_SECRET": e.ClientSecret} {
		if v == "" {
			return EMA{}, fmt.Errorf("%s is required when EMA_ENABLED=true", k)
		}
	}
	if len(e.Issuers) == 0 || len(e.Domains) == 0 {
		return EMA{}, fmt.Errorf("EMA_TRUSTED_ISSUERS and EMA_EMAIL_DOMAINS are required when EMA_ENABLED=true")
	}
	for _, i := range e.Issuers {
		id, ok := strings.CutPrefix(i, emaIssuerPrefix)
		if !ok || id == "" || strings.ContainsAny(id, "/?#") {
			return EMA{}, fmt.Errorf("EMA_TRUSTED_ISSUERS entry %q is not a Claude issuer URL (%s<id>)", i, emaIssuerPrefix)
		}
	}
	for _, d := range e.Domains {
		if strings.ContainsAny(d, "@/ ") || !strings.Contains(d, ".") {
			return EMA{}, fmt.Errorf("EMA_EMAIL_DOMAINS entry %q is not a domain", d)
		}
	}
	return e, nil
}

func (c Config) tenant() string { return c.EntraURL + "/" + c.TenantID }

func (c Config) EntraEndpoint(p string) string { return c.tenant() + "/oauth2/v2.0/" + p }
func (c Config) Issuer() string                { return c.tenant() + "/v2.0" }
func (c Config) JWKSURL() string               { return c.tenant() + "/discovery/v2.0/keys" }
func (c Config) APIScope() string              { return "api://" + c.ClientID + "/access" }
