package graph

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func itoa(i int) string { return strconv.Itoa(i) }

func TestErrorMessage(t *testing.T) {
	cases := []struct {
		status          int
		msg, ra, expect string
	}{
		{401, "", "", "Microsoft Graph rejected the token (401). Sign in again: reconnect the MCP server in your client."},
		{403, "", "", "Access denied (403): the app lacks consent for Tasks.ReadWrite, or your tenant requires admin consent. Sign in again or ask an admin to grant consent."},
		{403, "nope", "", "Access denied (403): the app lacks consent for Tasks.ReadWrite, or your tenant requires admin consent. Sign in again or ask an admin to grant consent: nope."},
		{404, "Item not found", "", "Not found (404): the list, task or checklist item id does not exist: Item not found."},
		{429, "", "12", "Rate limited by Microsoft Graph (429), still throttled after one retry. Try again in 12 seconds."},
		{429, "", "", "Rate limited by Microsoft Graph (429), still throttled after one retry. Try again in a few seconds."},
		{503, "", "", "Microsoft Graph service error (503). Try again later."},
		{400, "Invalid filter", "", "Microsoft Graph error 400: Invalid filter."},
	}
	for _, c := range cases {
		if got := ErrorMessage(c.status, c.msg, c.ra); got != c.expect {
			t.Errorf("%d: %q", c.status, got)
		}
	}
}

func TestRetryDelay(t *testing.T) {
	for in, want := range map[string]time.Duration{"3": 3 * time.Second, "": time.Second, "x": time.Second, "-1": time.Second, "120": 10 * time.Second, "Inf": 10 * time.Second, "1e30": 10 * time.Second} {
		if got := RetryDelay(in); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}

type fake struct {
	srv   *httptest.Server
	calls int
	auth  []string
}

func newClient(t *testing.T, h func(n int, w http.ResponseWriter, r *http.Request)) (*Client, *fake) {
	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls++
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		h(f.calls, w, r)
	}))
	t.Cleanup(f.srv.Close)
	c := NewClient(f.srv.URL, "test-token", f.srv.Client(), nil)
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return c, f
}

func TestRetriesOnce429(t *testing.T) {
	c, f := newClient(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			return
		}
		if r.Header.Get("Prefer") != `outlook.timezone="Europe/Berlin"` || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("headers %v", r.Header)
		}
		_, _ = w.Write([]byte(`{"ok":1}`))
	})
	var slept time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { slept = d; return nil }
	var out struct{ OK int }
	if err := c.Do(t.Context(), "GET", "/me", nil, &out); err != nil || out.OK != 1 || f.calls != 2 || f.auth[0] != "Bearer test-token" || slept != 7*time.Second {
		t.Fatalf("%v %+v %d", err, out, f.calls)
	}
}

func TestGivesUpAfterSecond429(t *testing.T) {
	c, f := newClient(t, func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) })
	err := c.Do(t.Context(), "GET", "/me", nil, nil)
	var ge *Error
	if !errors.As(err, &ge) || ge.Status != 429 || !strings.Contains(err.Error(), "Rate limited") || f.calls != 2 {
		t.Fatalf("%v %d", err, f.calls)
	}
}

func TestSleepHonoursCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	start := time.Now()
	if err := sleepCtx(ctx, time.Hour); !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("%v", err)
	}
}

func TestMapsErrorBodyWithoutPayload(t *testing.T) {
	c, _ := newClient(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"x","message":"gone","innerError":{"secret":1}}}`))
	})
	err := c.Do(t.Context(), "GET", "/me/todo/lists/bad", nil, nil)
	if err == nil || err.Error() != "Not found (404): the list, task or checklist item id does not exist: gone." {
		t.Fatalf("%v", err)
	}
}

func TestNoContentAndBody(t *testing.T) {
	c, _ := newClient(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "PATCH" || string(b) != `{"a":1}` {
			t.Errorf("%s %s", r.Method, b)
		}
		w.WriteHeader(204)
	})
	var out map[string]any
	if err := c.Do(t.Context(), "PATCH", "/x", map[string]int{"a": 1}, &out); err != nil || out != nil {
		t.Fatalf("%v %v", err, out)
	}
}

func TestAllFollowsNextLinkToLimit(t *testing.T) {
	c, f := newClient(t, nil)
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls++
		if f.calls == 1 {
			_, _ = w.Write([]byte(`{"value":[1,2],"@odata.nextLink":"` + f.srv.URL + `/me/todo/lists?$skip=2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"value":[3,4],"@odata.nextLink":"` + f.srv.URL + `/me/todo/lists?$skip=4"}`))
	})
	got, err := All[int](t.Context(), c, "/me/todo/lists", 3)
	if err != nil || len(got) != 3 || got[2] != 3 || f.calls != 2 {
		t.Fatalf("%v %v %d", err, got, f.calls)
	}
}

func TestRefusesNonGraphNextLink(t *testing.T) {
	evil := 0
	e := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { evil++ }))
	defer e.Close()
	c, _ := newClient(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":[1],"@odata.nextLink":"` + e.URL + `/x"}`))
	})
	_, err := All[int](t.Context(), c, "/me/todo/lists", 0)
	if err == nil || !strings.Contains(err.Error(), "refusing to call non-Graph URL") || evil != 0 {
		t.Fatalf("%v %d", err, evil)
	}
}
