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
	// Not from env; tests point these at fakes.
	EntraURL, GraphURL string
}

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
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || !(u.Scheme == "https" || (u.Scheme == "http" && u.Hostname() == "localhost")) {
		return Config{}, fmt.Errorf("BASE_URL must be an https URL (http only for localhost)")
	}

	raw := getenv("STATE_KEY")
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

	c.Addr, c.MetricsAddr = getenv("ADDR"), getenv("METRICS_ADDR")
	if c.Addr == "" {
		c.Addr = ":8080"
	}
	if c.MetricsAddr == "" {
		c.MetricsAddr = ":9090"
	}
	return c, nil
}

func (c Config) tenant() string { return c.EntraURL + "/" + c.TenantID }

func (c Config) EntraEndpoint(p string) string { return c.tenant() + "/oauth2/v2.0/" + p }
func (c Config) Issuer() string                { return c.tenant() + "/v2.0" }
func (c Config) JWKSURL() string               { return c.tenant() + "/discovery/v2.0/keys" }
func (c Config) APIScope() string              { return "api://" + c.ClientID + "/access" }
