// Package todo implements Microsoft To Do operations over Graph.
package todo

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/pflege-de-labs/todo-mcp/internal/graph"
)

type List struct {
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	WellknownListName string `json:"wellknownListName,omitempty"`
}

func ListLists(ctx context.Context, c *graph.Client) ([]List, error) {
	l, err := graph.All[List](ctx, c, c.Me()+"/todo/lists", 0)
	if l == nil {
		l = []List{} // encode as [] not null
	}
	return l, err
}

type DeleteListIn struct {
	ListName string `json:"listName" jsonschema:"Exact list name (case-insensitive). Prefixes are not accepted."`
}

type DeletedList struct {
	List
	Deleted bool `json:"deleted"`
}

// DeleteList deletes a list and all its tasks; it takes only an exact name and refuses built-in or ambiguous lists.
func DeleteList(ctx context.Context, c *graph.Client, in DeleteListIn) (DeletedList, error) {
	lists, err := ListLists(ctx, c)
	if err != nil {
		return DeletedList{}, err
	}
	var hits []List
	for _, l := range lists {
		if strings.EqualFold(l.DisplayName, strings.TrimSpace(in.ListName)) {
			hits = append(hits, l)
		}
	}
	switch {
	case len(hits) == 0:
		return DeletedList{}, fmt.Errorf("no list is named exactly %q, available: %s", in.ListName, names(lists))
	case len(hits) > 1:
		return DeletedList{}, fmt.Errorf("%d lists are named %q, refusing to pick one", len(hits), in.ListName)
	}
	l := hits[0]
	if l.WellknownListName != "" && l.WellknownListName != "none" {
		return DeletedList{}, fmt.Errorf("refusing to delete built-in list %q (%s)", l.DisplayName, l.WellknownListName)
	}
	if err := c.Do(ctx, "DELETE", c.Me()+"/todo/lists/"+url.PathEscape(l.ID), nil, nil); err != nil {
		return DeletedList{}, err
	}
	return DeletedList{List: l, Deleted: true}, nil
}
