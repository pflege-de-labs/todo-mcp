package oauth

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Allowlist decides where authorization codes may be sent.
type Allowlist struct {
	exact    map[string]bool
	loopback map[string]bool // hostnames allowed with any port
}

func isLoopbackHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// clean rejects what must never appear in a redirect URI: userinfo and fragments.
func clean(u *url.URL, raw string) bool {
	return u.User == nil && u.Fragment == "" && !strings.Contains(raw, "#")
}

func ParseAllowlist(entries []string) (Allowlist, error) {
	if len(entries) == 0 {
		return Allowlist{}, errors.New("redirect allowlist is empty")
	}
	a := Allowlist{exact: map[string]bool{}, loopback: map[string]bool{}}
	for _, e := range entries {
		if strings.Contains(e, "*") {
			base, ok := strings.CutSuffix(e, ":*")
			u, err := url.Parse(base)
			if !ok || err != nil || u.Scheme != "http" || !isLoopbackHost(u.Hostname()) ||
				u.Port() != "" || u.Path != "" || !clean(u, e) {
				return Allowlist{}, fmt.Errorf("invalid wildcard redirect entry %q", e)
			}
			a.loopback[u.Hostname()] = true
			continue
		}
		u, err := url.Parse(e)
		if err != nil || u.Scheme == "" || u.Host == "" || !clean(u, e) {
			return Allowlist{}, fmt.Errorf("invalid redirect entry %q", e)
		}
		a.exact[e] = true
	}
	return a, nil
}

func (a Allowlist) Allowed(uri string) bool {
	if a.exact[uri] {
		return true
	}
	u, err := url.Parse(uri)
	return err == nil && u.Scheme == "http" && a.loopback[u.Hostname()] && clean(u, uri)
}

// RedirectMatches applies RFC 8252 §7.3: loopback redirects may use any port.
func RedirectMatches(registered []string, got string) bool {
	g, err := url.Parse(got)
	if err != nil || !clean(g, got) {
		return false
	}
	for _, r := range registered {
		if r == got {
			return true
		}
		ru, err := url.Parse(r)
		if err == nil && ru.Scheme == "http" && isLoopbackHost(ru.Hostname()) &&
			g.Scheme == "http" && g.Hostname() == ru.Hostname() && g.Path == ru.Path && g.RawQuery == ru.RawQuery {
			return true
		}
	}
	return false
}
