package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
)

func TestRunRejectsBadEnv(t *testing.T) {
	if err := run(context.Background(), func(string) string { return "" }); err == nil {
		t.Fatal("want error")
	}
}

func TestRunCleanShutdown(t *testing.T) {
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"keys":[]}`)) }))
	defer jwks.Close()
	load = func(g func(string) string) (config.Config, error) {
		c, err := config.Load(g)
		c.EntraURL = jwks.URL
		return c, err
	}
	defer func() { load = config.Load }()
	env := map[string]string{"BASE_URL": "https://mcp.example.com", "TENANT_ID": "t", "CLIENT_ID": "c", "CLIENT_SECRET": "s",
		"STATE_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)), "ADDR": "127.0.0.1:0", "METRICS_ADDR": "127.0.0.1:0"}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, func(k string) string { return env[k] }) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean shutdown returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return")
	}
}
