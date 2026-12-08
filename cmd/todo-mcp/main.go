// Command todo-mcp serves a multi-user Microsoft To Do MCP server over HTTP.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // the distroless image ships no zoneinfo

	"github.com/pflege-de-labs/todo-mcp/internal/app"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
)

var version = "dev"

var load = config.Load // seam so tests can point Entra at a fake

func main() {
	// The release workflow checks the linked-in version with --version.
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println(version)
		return
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Getenv); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func newServer(addr string, h http.Handler) *http.Server {
	// WriteTimeout outlasts the 55 s per-request deadline on /mcp.
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 65 * time.Second, IdleTimeout: 120 * time.Second}
}

func run(ctx context.Context, getenv func(string) string) error {
	cfg, err := load(getenv)
	if err != nil {
		return err
	}
	a, err := app.New(ctx, cfg, &http.Client{Timeout: 30 * time.Second,
		// Never replay secrets or tokens to a redirect target.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, version)
	if err != nil {
		return err
	}
	servers := []*http.Server{newServer(cfg.Addr, a.Handler), newServer(cfg.MetricsAddr, a.Metrics)}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return err
		}
		go func() { errc <- s.Serve(ln) }()
	}
	slog.Info("started", "version", version, "addr", cfg.Addr, "metrics_addr", cfg.MetricsAddr, "base_url", cfg.BaseURL)

	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for _, s := range servers {
		err = errors.Join(err, s.Shutdown(sctx))
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
