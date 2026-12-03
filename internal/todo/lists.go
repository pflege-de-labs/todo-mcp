// Package todo implements Microsoft To Do operations over Graph.
package todo

import (
	"context"

	"github.com/pflege-de-labs/todo-mcp/internal/graph"
)

type List struct {
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	WellknownListName string `json:"wellknownListName,omitempty"`
}

func ListLists(ctx context.Context, c *graph.Client) ([]List, error) {
	l, err := graph.All[List](ctx, c, "/me/todo/lists", 0)
	if l == nil {
		l = []List{} // encode as [] not null
	}
	return l, err
}
