package graph

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

func newOBO(t *testing.T, h http.HandlerFunc) *OBO {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	m, _, _ := telemetry.New()
	return NewOBO(config.Config{TenantID: "t", ClientID: "c", ClientSecret: "s", EntraURL: srv.URL}, srv.Client(), m)
}

func TestOBOCachesAndCollapses(t *testing.T) {
	var hits atomic.Int32
	expires := 3600
	o := newOBO(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = r.ParseForm()
		f := r.PostForm
		if f.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || f.Get("requested_token_use") != "on_behalf_of" ||
			f.Get("scope") != "https://graph.microsoft.com/Tasks.ReadWrite" || f.Get("assertion") == "" {
			t.Errorf("bad form %v", f)
		}
		_, _ = w.Write([]byte(`{"access_token":"g-` + f.Get("assertion") + `","expires_in":` + itoa(expires) + `}`))
	})
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			if tok, err := o.Token(t.Context(), "A"); err != nil || tok != "g-A" {
				t.Errorf("%q %v", tok, err)
			}
		}()
	}
	close(gate)
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("hits %d", hits.Load())
	}
	_, _ = o.Token(t.Context(), "A")
	if hits.Load() != 1 {
		t.Fatal("cache miss")
	}
	if tok, _ := o.Token(t.Context(), "B"); tok != "g-B" {
		t.Fatalf("got %q", tok)
	}
	if hits.Load() != 2 {
		t.Fatal("different assertion must hit")
	}
	expires = 240
	_, _ = o.Token(t.Context(), "C")
	_, _ = o.Token(t.Context(), "C")
	if hits.Load() != 4 {
		t.Fatalf("short-lived token reused: %d", hits.Load())
	}
}

func TestOBOError(t *testing.T) {
	o := newOBO(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"AADSTS secret detail"}`))
	})
	_, err := o.Token(t.Context(), "SECRET-ASSERTION")
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "AADSTS") {
		t.Fatalf("%v", err)
	}
}

func TestOBOHungEntraReturnsOnCallerDeadline(t *testing.T) {
	release := make(chan struct{})
	o := newOBO(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := o.Token(ctx, "A"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestOBOErrorWithoutCode(t *testing.T) {
	o := newOBO(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) })
	if _, err := o.Token(t.Context(), "A"); err == nil || !strings.Contains(err.Error(), "http_502") {
		t.Fatalf("%v", err)
	}
}
