package todo

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pflege-de-labs/todo-mcp/internal/graph"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

func TestListListsPages(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("p") == "2" {
			_, _ = fmt.Fprint(w, `{"value":[{"id":"3","displayName":"C"}]}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"value":[{"id":"1","displayName":"A","wellknownListName":"defaultList"},{"id":"2","displayName":"B"}],"@odata.nextLink":%q}`, srv.URL+"/me/todo/lists?p=2")
	}))
	defer srv.Close()
	m, _, _ := telemetry.New()
	got, err := ListLists(context.Background(), graph.NewClient(srv.URL, "t", srv.Client(), m))
	if err != nil || len(got) != 3 || got[0].WellknownListName != "defaultList" || got[2].ID != "3" {
		t.Fatalf("got %+v err %v", got, err)
	}
}
