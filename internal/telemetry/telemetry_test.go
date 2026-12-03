package telemetry

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetrics(t *testing.T) {
	m, h, err := New()
	if err != nil {
		t.Fatal(err)
	}
	m.Route("x", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	b, _ := io.ReadAll(rec.Body)
	body := string(b)
	if !strings.Contains(body, "http_server_request_duration") || !strings.Contains(body, `route="x"`) {
		t.Fatalf("missing metric:\n%s", body)
	}
}
