package config

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

var key32 = base64.StdEncoding.EncodeToString(make([]byte, 32))

func env(over map[string]string) func(string) string {
	m := map[string]string{
		"BASE_URL": "https://mcp.example.com", "TENANT_ID": "t", "CLIENT_ID": "c",
		"CLIENT_SECRET": "s", "STATE_KEY": key32,
	}
	for k, v := range over {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.MetricsAddr != ":9090" || c.BaseURL != "https://mcp.example.com" {
		t.Fatalf("got %+v", c)
	}
	want := []string{"http://localhost:*", "http://127.0.0.1:*", "https://claude.ai/api/mcp/auth_callback"}
	if !reflect.DeepEqual(c.AllowedRedirects, want) {
		t.Fatalf("allowlist %v", c.AllowedRedirects)
	}
	if len(c.StateKey) != 32 || c.EntraURL == "" || c.GraphURL == "" {
		t.Fatalf("got %+v", c)
	}
	if c.EntraEndpoint("token") != "https://login.microsoftonline.com/t/oauth2/v2.0/token" ||
		c.Issuer() != "https://login.microsoftonline.com/t/v2.0" ||
		c.JWKSURL() != "https://login.microsoftonline.com/t/discovery/v2.0/keys" ||
		c.APIScope() != "api://c/access" {
		t.Fatalf("helpers wrong")
	}
}

func TestLoadRejects(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	cases := []struct{ name, v, val string }{
		{"missing BASE_URL", "BASE_URL", ""},
		{"missing TENANT_ID", "TENANT_ID", ""},
		{"missing CLIENT_ID", "CLIENT_ID", ""},
		{"missing CLIENT_SECRET", "CLIENT_SECRET", ""},
		{"missing STATE_KEY", "STATE_KEY", ""},
		{"not base64", "STATE_KEY", "!!!notbase64"},
		{"16 bytes", "STATE_KEY", short},
		{"http remote", "BASE_URL", "http://example.com"},
		{"http localhost.evil", "BASE_URL", "http://localhost.evil.com"},
		{"no host", "BASE_URL", "https://"},
		{"userinfo", "BASE_URL", "https://u:p@mcp.example.com"},
		{"query", "BASE_URL", "https://mcp.example.com?a=b"},
		{"fragment", "BASE_URL", "https://mcp.example.com#x"},
		{"path", "BASE_URL", "https://mcp.example.com/mcp"},
		{"trailing slash", "BASE_URL", "https://mcp.example.com/"},
		{"uppercase host", "BASE_URL", "https://MCP.example.com"},
		{"port 443", "BASE_URL", "https://mcp.example.com:443"},
		{"port 80", "BASE_URL", "http://localhost:80"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(env(map[string]string{tc.v: tc.val}))
			if err == nil || !strings.Contains(err.Error(), tc.v) {
				t.Fatalf("want error naming %s, got %v", tc.v, err)
			}
		})
	}
}

func TestLoadLocalhostHTTP(t *testing.T) {
	if _, err := Load(env(map[string]string{"BASE_URL": "http://localhost:8080"})); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAllowlistOverride(t *testing.T) {
	c, err := Load(env(map[string]string{"ALLOWED_REDIRECT_URIS": " https://a.example/cb ,http://localhost:*"}))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://a.example/cb", "http://localhost:*"}; !reflect.DeepEqual(c.AllowedRedirects, want) {
		t.Fatalf("got %v", c.AllowedRedirects)
	}
}

func TestLoadStateKeyTrimsWhitespace(t *testing.T) {
	if _, err := Load(env(map[string]string{"STATE_KEY": key32 + "\n"})); err != nil {
		t.Fatal(err)
	}
}

func emaEnv(over map[string]string) func(string) string {
	m := map[string]string{
		"EMA_ENABLED": "true", "EMA_TRUSTED_ISSUERS": "https://identity.anthropic.com/issuers/abc",
		"EMA_EMAIL_DOMAINS": "Example.COM", "EMA_GROUP_ID": "g", "EMA_CLIENT_ID": "ec", "EMA_CLIENT_SECRET": "es",
	}
	for k, v := range over {
		m[k] = v
	}
	return env(m)
}

func TestLoadEMADisabledByDefault(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || c.EMA.Enabled || strings.Contains(strings.Join(c.AllowedRedirects, ","), "idjag") {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestLoadEMA(t *testing.T) {
	c, err := Load(emaEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	e := c.EMA
	if !e.Enabled || e.Domains[0] != "example.com" || e.GroupID != "g" || e.ClientID != "ec" || e.ClientSecret != "es" ||
		c.AllowedRedirects[len(c.AllowedRedirects)-1] != IDJAGRedirect {
		t.Fatalf("%+v %v", e, c.AllowedRedirects)
	}
}

func TestLoadEMARejects(t *testing.T) {
	for name, over := range map[string]map[string]string{
		"bad flag":       {"EMA_ENABLED": "yes"},
		"no issuers":     {"EMA_TRUSTED_ISSUERS": ""},
		"other host":     {"EMA_TRUSTED_ISSUERS": "https://evil.example/issuers/abc"},
		"lookalike host": {"EMA_TRUSTED_ISSUERS": "https://identity.anthropic.com.evil/issuers/abc"},
		"empty id":       {"EMA_TRUSTED_ISSUERS": "https://identity.anthropic.com/issuers/"},
		"trailing slash": {"EMA_TRUSTED_ISSUERS": "https://identity.anthropic.com/issuers/abc/"},
		"http":           {"EMA_TRUSTED_ISSUERS": "http://identity.anthropic.com/issuers/abc"},
		"no domains":     {"EMA_EMAIL_DOMAINS": ""},
		"domain with @":  {"EMA_EMAIL_DOMAINS": "@example.com"},
		"no group":       {"EMA_GROUP_ID": ""},
		"no client":      {"EMA_CLIENT_ID": ""},
		"no secret":      {"EMA_CLIENT_SECRET": ""},
	} {
		if _, err := Load(emaEnv(over)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
