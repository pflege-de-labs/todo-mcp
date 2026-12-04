package oauth

import "testing"

var defaultEntries = []string{"http://localhost:*", "http://127.0.0.1:*", "https://claude.ai/api/mcp/auth_callback"}

func TestParseAllowlistErrors(t *testing.T) {
	for _, e := range [][]string{
		nil, {}, {"https://*.example.com:*"}, {"https://localhost:*"}, {"http://evil.example:*"},
		{"http://localhost:*/x"}, {"http://localhost:80:*"}, {"://bad"}, {""}, {"http://user@localhost:*"},
	} {
		if _, err := ParseAllowlist(e); err == nil {
			t.Errorf("%q: want error", e)
		}
	}
	if _, err := ParseAllowlist(append(defaultEntries, "http://[::1]:*")); err != nil {
		t.Fatal(err)
	}
}

func TestAllowed(t *testing.T) {
	a, err := ParseAllowlist(append(defaultEntries, "http://[::1]:*"))
	if err != nil {
		t.Fatal(err)
	}
	for uri, want := range map[string]bool{
		"http://localhost:49311/callback":              true,
		"http://127.0.0.1:1/x":                         true,
		"http://localhost/cb":                          true,
		"http://localhost:1/cb?a=b":                    true,
		"http://[::1]:8080/cb":                         true,
		"https://claude.ai/api/mcp/auth_callback":      true,
		"https://claude.ai/api/mcp/auth_callback/x":    false,
		"https://claude.ai/api/mcp/auth_callback?x=1":  false,
		"https://claude.ai:443/api/mcp/auth_callback":  false,
		"https://evil.example/cb":                      false,
		"http://localhost.evil.example/cb":             false,
		"http://192.168.1.1/cb":                        false,
		"http://localhost:1/cb#frag":                   false,
		"http://user@localhost:1/cb":                   false,
		"https://user@claude.ai/api/mcp/auth_callback": false,
		"https://localhost:1/cb":                       false,
		"javascript:alert(1)":                          false,
		"":                                             false,
	} {
		if got := a.Allowed(uri); got != want {
			t.Errorf("Allowed(%q)=%v want %v", uri, got, want)
		}
	}
}

func TestRedirectMatches(t *testing.T) {
	reg := []string{"http://localhost:49311/callback", "https://claude.ai/cb"}
	for got, want := range map[string]bool{
		"http://localhost:5000/callback":     true,
		"http://localhost:49311/callback":    true,
		"http://localhost:5000/other":        false,
		"http://127.0.0.1:5000/callback":     false,
		"http://localhost:5000/callback?x=1": false,
		"http://u@localhost:5000/callback":   false,
		"http://localhost:5000/callback#f":   false,
		"https://localhost:5000/callback":    false,
		"https://claude.ai/cb":               true,
		"https://claude.ai:8443/cb":          false,
		"https://claude.ai/other":            false,
	} {
		if RedirectMatches(reg, got) != want {
			t.Errorf("RedirectMatches(%q)=%v want %v", got, !want, want)
		}
	}
}
