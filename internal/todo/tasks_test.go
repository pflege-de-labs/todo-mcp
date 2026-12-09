package todo

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pflege-de-labs/todo-mcp/internal/graph"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

type call struct{ method, path, query, body string }

const listsJSON = `{"value":[{"id":"L1","displayName":"Work"},{"id":"L2","displayName":"Workshop"},{"id":"L3","displayName":"Home"}]}`

// fakeGraph serves the list fixture and hands every other request to h; it records all non-list calls.
func fakeGraph(t *testing.T, h func(c call) (int, string)) (*graph.Client, *[]call) {
	t.Helper()
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/me/todo/lists" {
			_, _ = io.WriteString(w, listsJSON)
			return
		}
		b, _ := io.ReadAll(r.Body)
		c := call{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, string(b)}
		calls = append(calls, c)
		status, out := h(c)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, out)
	}))
	t.Cleanup(srv.Close)
	m, _, _ := telemetry.New()
	return graph.NewClient(srv.URL, "t", srv.Client(), m), &calls
}

func js(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestResolveList(t *testing.T) {
	lists := []List{{ID: "1", DisplayName: "Work"}, {ID: "2", DisplayName: "Workshop"}, {ID: "3", DisplayName: "Home"}, {ID: "4", DisplayName: "home"}}
	for _, tc := range []struct {
		ref        ListRef
		id, errHas string
	}{
		{ListRef{ListID: "2"}, "2", ""},
		{ListRef{ListID: "9"}, "", `no list with id "9"`},
		{ListRef{ListName: " WORK "}, "1", ""},
		{ListRef{ListName: "works"}, "2", ""},
		{ListRef{ListName: "home"}, "", "ambiguous: 2 lists"},
		{ListRef{ListName: "wor"}, "", `several lists: "Work", "Workshop"`},
		{ListRef{ListName: "x"}, "", `available: "Work", "Workshop", "Home", "home"`},
		{ListRef{}, "", "exactly one"},
		{ListRef{ListID: "1", ListName: "Work"}, "", "exactly one"},
	} {
		l, err := resolveList(lists, tc.ref)
		if tc.errHas != "" {
			if err == nil || !strings.Contains(err.Error(), tc.errHas) {
				t.Errorf("%+v: err %v, want %q", tc.ref, err, tc.errHas)
			}
			continue
		}
		if err != nil || l.ID != tc.id {
			t.Errorf("%+v: got %+v %v", tc.ref, l, err)
		}
	}
}

func TestDates(t *testing.T) {
	if d, err := toGraphDue("2026-12-24"); err != nil || *d != (DateTime{"2026-12-24T00:00:00", TZ}) {
		t.Fatalf("%v %v", d, err)
	}
	for _, bad := range []string{"2026-02-30", "24.12.2026", "2026-1-5"} {
		if _, err := toGraphDue(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for in, want := range map[DateTime]string{
		{"2026-12-24T00:00:00.0000000", TZ}:                        "2026-12-24",
		{"2026-12-24T00:00:00.0000000", "W. Europe Standard Time"}: "2026-12-24",
		{"2026-12-23T23:00:00.0000000", "UTC"}:                     "2026-12-24", // Berlin midnight in winter
		{"2026-06-23T22:00:00.0000000", "Etc/UTC"}:                 "2026-06-24", // and in summer
		{"2026-12-24T09:00:00.0000000", "Pacific Standard Time"}:   "2026-12-24",
	} {
		if got := fromGraphDue(&in); got != want {
			t.Errorf("%v: %s, want %s", in, got, want)
		}
	}
	if fromGraphDue(nil) != "" {
		t.Error("nil due")
	}
}

func TestCreateList(t *testing.T) {
	c, calls := fakeGraph(t, func(call) (int, string) { return 201, `{"id":"L9","displayName":"New"}` })
	got, err := CreateList(context.Background(), c, CreateListIn{"  workshop "})
	if err != nil || js(t, got) != `{"id":"L2","displayName":"Workshop","created":false}` || len(*calls) != 0 {
		t.Fatalf("existing: %s %v %v", js(t, got), err, *calls)
	}
	got, err = CreateList(context.Background(), c, CreateListIn{" New "})
	if err != nil || js(t, got) != `{"id":"L9","displayName":"New","created":true}` {
		t.Fatalf("new: %s %v", js(t, got), err)
	}
	if c := (*calls)[0]; c.method != "POST" || c.path != "/me/todo/lists" || c.body != `{"displayName":"New"}` {
		t.Fatalf("call %+v", c)
	}
	if _, err := CreateList(context.Background(), c, CreateListIn{" "}); err == nil {
		t.Fatal("empty name accepted")
	}
}

func TestListTasks(t *testing.T) {
	c, calls := fakeGraph(t, func(call) (int, string) {
		return 200, `{"value":[{"id":"T1","title":"a","status":"notStarted","importance":"normal","dueDateTime":{"dateTime":"2026-12-24T00:00:00.0000000","timeZone":"Europe/Berlin"}}]}`
	})
	ctx := context.Background()
	got, err := ListTasks(ctx, c, ListTasksIn{ListRef: ListRef{ListName: "home"}})
	if err != nil || js(t, got) != `{"list":{"id":"L3","name":"Home"},"count":1,"tasks":[{"id":"T1","title":"a","status":"notStarted","due":"2026-12-24","importance":"normal"}]}` {
		t.Fatalf("%s %v", js(t, got), err)
	}
	for in, q := range map[ListTasksIn]string{
		{ListRef: ListRef{ListID: "L1"}}:                               "%24filter=status+ne+%27completed%27&%24top=50",
		{ListRef: ListRef{ListID: "L1"}, Status: "all", Top: 500}:      "%24top=100",
		{ListRef: ListRef{ListID: "L1"}, Status: "inProgress", Top: 3}: "%24filter=status+eq+%27inProgress%27&%24top=3",
	} {
		*calls = nil
		if _, err := ListTasks(ctx, c, in); err != nil || (*calls)[0].query != q || (*calls)[0].path != "/me/todo/lists/L1/tasks" {
			t.Errorf("%+v: %v %+v", in, err, *calls)
		}
	}
	for _, in := range []ListTasksIn{{ListRef: ListRef{ListID: "L1"}, Status: "x' or 1 eq 1"}, {ListRef: ListRef{ListID: "L1"}, Top: 1001}, {ListRef: ListRef{ListID: "L1"}, Top: -1}} {
		if _, err := ListTasks(ctx, c, in); err == nil {
			t.Errorf("%+v accepted", in)
		}
	}
}

func TestListTasksEmptyIsArray(t *testing.T) {
	c, _ := fakeGraph(t, func(call) (int, string) { return 200, `{"value":[]}` })
	got, err := ListTasks(context.Background(), c, ListTasksIn{ListRef: ListRef{ListID: "L1"}})
	if err != nil || !strings.Contains(js(t, got), `"tasks":[]`) {
		t.Fatalf("%s %v", js(t, got), err)
	}
}

func TestCreateTasks(t *testing.T) {
	c, calls := fakeGraph(t, func(c call) (int, string) {
		switch {
		case strings.Contains(c.body, `"title":"bad"`):
			return 400, `{"error":{"message":"nope"}}`
		case strings.HasSuffix(c.path, "/checklistItems") && strings.Contains(c.body, "broken"):
			return 500, `{}`
		case strings.HasSuffix(c.path, "/checklistItems"):
			return 201, `{"id":"C1","displayName":"step","isChecked":false}`
		}
		return 201, `{"id":"T1","title":"ok","status":"notStarted","importance":"high"}`
	})
	in := CreateTasksIn{ListRef: ListRef{ListName: "work"}, Tasks: []NewTask{
		{Title: " ok ", Body: "note", DueDate: "2026-12-24", Importance: "high", Checklist: []string{"step", "broken"}, LinkedURL: "https://example.com/PR-1"},
		{Title: "bad"},
	}}
	got, err := CreateTasks(context.Background(), c, in)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"list":{"id":"L1","name":"Work"},"created":1,"failed":1,"results":[` +
		`{"id":"T1","title":"ok","status":"notStarted","importance":"high","list":"Work","checklist":[{"id":"C1","name":"step","checked":false}],"errors":["checklist item \"broken\": Microsoft Graph service error (500). Try again later."]},` +
		`{"title":"bad","error":"Microsoft Graph error 400: nope."}]}`
	if js(t, got) != want {
		t.Fatalf("got  %s\nwant %s", js(t, got), want)
	}
	first := (*calls)[0]
	if first.path != "/me/todo/lists/L1/tasks" || first.body != `{"title":"ok","body":{"content":"note","contentType":"text"},"dueDateTime":{"dateTime":"2026-12-24T00:00:00","timeZone":"Europe/Berlin"},"importance":"high","linkedResources":[{"webUrl":"https://example.com/PR-1","applicationName":"Claude","displayName":"https://example.com/PR-1"}]}` {
		t.Fatalf("first call %+v", first)
	}
	if p := (*calls)[1].path; p != "/me/todo/lists/L1/tasks/T1/checklistItems" {
		t.Fatalf("checklist path %s", p)
	}
}

func TestCreateTasksValidatesFirst(t *testing.T) {
	c, calls := fakeGraph(t, func(call) (int, string) { return 201, `{}` })
	ctx := context.Background()
	for _, tasks := range [][]NewTask{
		nil,
		make([]NewTask, MaxWrites+1),
		{{Title: "a", Checklist: make([]string, 30)}, {Title: "b", Checklist: make([]string, 19)}}, // 51 writes
		{{Title: "ok"}, {Title: "x", DueDate: "2026-13-01"}},
		{{Title: "x", Importance: "urgent"}},
		{{Title: "x", LinkedURL: "javascript:alert(1)"}},
		{{Title: "x", Checklist: []string{" "}}},
		{{Title: " "}},
	} {
		if _, err := CreateTasks(ctx, c, CreateTasksIn{ListRef: ListRef{ListID: "L1"}, Tasks: tasks}); err == nil {
			t.Errorf("%+v accepted", tasks)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("graph called: %+v", *calls)
	}
}

func TestCreateTaskWriteBudget(t *testing.T) {
	c, calls := fakeGraph(t, func(call) (int, string) { return 201, `{}` })
	in := CreateTaskIn{ListRef{ListID: "L1"}, NewTask{Title: "x", Checklist: make([]string, MaxWrites)}}
	if _, err := CreateTask(context.Background(), c, in); err == nil || !strings.Contains(err.Error(), "split") || len(*calls) != 0 {
		t.Fatalf("%v %+v", err, *calls)
	}
}

func TestCreateTask(t *testing.T) {
	c, calls := fakeGraph(t, func(call) (int, string) {
		return 201, `{"id":"T1","title":"x","status":"notStarted","importance":"normal"}`
	})
	got, err := CreateTask(context.Background(), c, CreateTaskIn{ListRef{ListID: "L3"}, NewTask{Title: "x"}})
	if err != nil || js(t, got) != `{"id":"T1","title":"x","status":"notStarted","importance":"normal","list":"Home"}` || (*calls)[0].body != `{"title":"x"}` {
		t.Fatalf("%s %v %+v", js(t, got), err, *calls)
	}
}

func TestUpdateTask(t *testing.T) {
	c, calls := fakeGraph(t, func(call) (int, string) {
		return 200, `{"id":"a/b","title":"x","status":"completed","importance":"low"}`
	})
	ctx := context.Background()
	empty, due := "", "2027-01-02"
	got, err := UpdateTask(ctx, c, UpdateTaskIn{TaskRef: TaskRef{ListRef{ListID: "L1"}, "a/b"}, Body: &empty, DueDate: &due, Importance: "low"})
	if err != nil || js(t, got) != `{"id":"a/b","title":"x","status":"completed","importance":"low","list":"Work"}` {
		t.Fatalf("%s %v", js(t, got), err)
	}
	// An empty body clears the note; the task id is escaped.
	if c := (*calls)[0]; c.method != "PATCH" || c.path != "/me/todo/lists/L1/tasks/a%2Fb" ||
		c.body != `{"body":{"content":"","contentType":"text"},"dueDateTime":{"dateTime":"2027-01-02T00:00:00","timeZone":"Europe/Berlin"},"importance":"low"}` {
		t.Fatalf("call %+v", c)
	}
	*calls = nil
	if _, err := CompleteTask(ctx, c, TaskRef{ListRef{ListID: "L1"}, "T1"}); err != nil || (*calls)[0].body != `{"status":"completed"}` {
		t.Fatalf("complete: %v %+v", err, *calls)
	}
	blank, bad := " ", "tomorrow"
	for _, in := range []UpdateTaskIn{
		{TaskRef: TaskRef{ListRef{ListID: "L1"}, "T1"}, Status: "done"},
		{TaskRef: TaskRef{ListRef{ListID: "L1"}, "T1"}, Importance: "urgent"},
		{TaskRef: TaskRef{ListRef{ListID: "L1"}, "T1"}, Title: &blank},
		{TaskRef: TaskRef{ListRef{ListID: "L1"}, "T1"}, DueDate: &bad},
		{TaskRef: TaskRef{ListRef{ListID: "L1"}, ""}},
	} {
		if _, err := UpdateTask(ctx, c, in); err == nil {
			t.Errorf("%+v accepted", in)
		}
	}
}

func TestChecklistItems(t *testing.T) {
	c, calls := fakeGraph(t, func(c call) (int, string) {
		switch c.method {
		case "GET":
			return 200, `{"value":[{"id":"C1","displayName":"Step","isChecked":true},{"id":"C2","displayName":"dup","isChecked":false},{"id":"C3","displayName":"DUP","isChecked":false}]}`
		case "PATCH":
			return 200, `{"id":"C1","displayName":"Step","isChecked":` + strings.TrimSuffix(strings.TrimPrefix(c.body, `{"isChecked":`), "}") + `}`
		}
		return 201, `{"id":"C9","displayName":"new","isChecked":false}`
	})
	ctx := context.Background()
	ref := TaskRef{ListRef{ListID: "L1"}, "T1"}
	if got, err := AddChecklistItem(ctx, c, AddChecklistItemIn{ref, " new "}); err != nil || js(t, got) != `{"id":"C9","name":"new","checked":false}` || (*calls)[0].body != `{"displayName":"new"}` {
		t.Fatalf("add: %s %v %+v", js(t, got), err, *calls)
	}
	// Flips the checked item by name.
	got, err := ToggleChecklistItem(ctx, c, ToggleChecklistItemIn{TaskRef: ref, ItemName: " step "})
	if err != nil || js(t, got) != `{"id":"C1","name":"Step","checked":false}` {
		t.Fatalf("flip: %s %v", js(t, got), err)
	}
	if last := (*calls)[len(*calls)-1]; last.path != "/me/todo/lists/L1/tasks/T1/checklistItems/C1" || last.body != `{"isChecked":false}` {
		t.Fatalf("patch %+v", last)
	}
	yes := true
	if got, err := ToggleChecklistItem(ctx, c, ToggleChecklistItemIn{TaskRef: ref, ChecklistItemID: "C1", Checked: &yes}); err != nil || !got.Checked {
		t.Fatalf("explicit: %+v %v", got, err)
	}
	for in, errHas := range map[ToggleChecklistItemIn]string{
		{TaskRef: ref, ItemName: "dup"}:                      `several checklist items match "dup"`,
		{TaskRef: ref, ItemName: "none"}:                     `no checklist items match "none", items: "Step", "dup", "DUP"`,
		{TaskRef: ref}:                                       "exactly one",
		{TaskRef: ref, ItemName: "a", ChecklistItemID: "C1"}: "exactly one",
	} {
		if _, err := ToggleChecklistItem(ctx, c, in); err == nil || !strings.Contains(err.Error(), errHas) {
			t.Errorf("%+v: %v, want %q", in, err, errHas)
		}
	}
}

func TestDeleteList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET":
			_, _ = io.WriteString(w, `{"value":[{"id":"L0","displayName":"Tasks","wellknownListName":"defaultList"},`+
				`{"id":"a/b=","displayName":"tmp-list","wellknownListName":"none"},{"id":"D1","displayName":"dup"},{"id":"D2","displayName":"Dup"}]}`)
		case r.Method == "DELETE" && r.URL.EscapedPath() == "/me/todo/lists/a%2Fb=":
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.EscapedPath())
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	m, _, _ := telemetry.New()
	c := graph.NewClient(srv.URL, "t", srv.Client(), m)
	ctx := context.Background()
	got, err := DeleteList(ctx, c, DeleteListIn{" TMP-LIST "})
	if err != nil || js(t, got) != `{"id":"a/b=","displayName":"tmp-list","wellknownListName":"none","deleted":true}` {
		t.Fatalf("%s %v", js(t, got), err)
	}
	for name, errHas := range map[string]string{
		"tasks": "built-in list",
		"tmp":   `no list is named exactly "tmp"`, // prefixes never match
		"a/b=":  "no list is named exactly",       // nor ids
		"dup":   "2 lists are named",
		"":      "no list is named exactly",
	} {
		if _, err := DeleteList(ctx, c, DeleteListIn{name}); err == nil || !strings.Contains(err.Error(), errHas) {
			t.Errorf("%q: %v, want %q", name, err, errHas)
		}
	}
}
