// Package telemetry wires OpenTelemetry instruments to a Prometheus endpoint.
package telemetry

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel/attribute"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdk "go.opentelemetry.io/otel/sdk/metric"
)

type Metrics struct {
	req, oauth, tool metric.Int64Counter
	reqDur, upDur    metric.Float64Histogram
}

// New uses a private registry so tests and multiple instances do not collide.
func New() (*Metrics, http.Handler, error) {
	reg := prometheus.NewRegistry()
	exp, err := otelprom.New(otelprom.WithRegisterer(reg))
	if err != nil {
		return nil, nil, err
	}
	mt := sdk.NewMeterProvider(sdk.WithReader(exp)).Meter("todo-mcp")
	m := &Metrics{}
	if m.req, err = mt.Int64Counter("http.server.requests"); err != nil {
		return nil, nil, err
	}
	if m.oauth, err = mt.Int64Counter("oauth.requests"); err != nil {
		return nil, nil, err
	}
	if m.tool, err = mt.Int64Counter("mcp.tool.calls"); err != nil {
		return nil, nil, err
	}
	if m.reqDur, err = mt.Float64Histogram("http.server.request.duration", metric.WithUnit("s")); err != nil {
		return nil, nil, err
	}
	if m.upDur, err = mt.Float64Histogram("upstream.request.duration", metric.WithUnit("s")); err != nil {
		return nil, nil, err
	}
	return m, promhttp.HandlerFor(reg, promhttp.HandlerOpts{}), nil
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

// Unwrap keeps http.ResponseController features working.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (m *Metrics) Route(route string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		h.ServeHTTP(sw, r)
		a := metric.WithAttributes(attribute.String("route", route), attribute.String("method", r.Method), attribute.String("status", strconv.Itoa(sw.status)))
		m.req.Add(r.Context(), 1, a)
		m.reqDur.Record(r.Context(), time.Since(start).Seconds(), a)
	})
}

func (m *Metrics) OAuth(ctx context.Context, endpoint, outcome string) {
	m.oauth.Add(ctx, 1, metric.WithAttributes(attribute.String("endpoint", endpoint), attribute.String("outcome", outcome)))
}

func (m *Metrics) Upstream(ctx context.Context, target string, status int, d time.Duration) {
	m.upDur.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.String("target", target), attribute.String("status", strconv.Itoa(status))))
}

func (m *Metrics) Tool(ctx context.Context, name string, isError bool) {
	m.tool.Add(ctx, 1, metric.WithAttributes(attribute.String("tool", name), attribute.Bool("error", isError)))
}
