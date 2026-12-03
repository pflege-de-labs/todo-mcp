// Package server builds the MCP server and its tools.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pflege-de-labs/todo-mcp/internal/graph"
	"github.com/pflege-de-labs/todo-mcp/internal/resource"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
	"github.com/pflege-de-labs/todo-mcp/internal/todo"
)

type deps struct {
	obo      *graph.OBO
	graphURL string
	hc       *http.Client
	m        *telemetry.Metrics
}

func New(obo *graph.OBO, graphURL string, hc *http.Client, m *telemetry.Metrics, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "ms-todo", Version: version}, nil)
	d := deps{obo, graphURL, hc, m}
	mcp.AddTool(s, &mcp.Tool{Name: "todo_list_lists", Description: "List all Microsoft To Do task lists (id, displayName, wellknownListName)."},
		run(d, "todo_list_lists", func(ctx context.Context, c *graph.Client, _ any) (any, error) { return todo.ListLists(ctx, c) }))
	return s
}

// run exchanges the caller token, calls fn and returns its JSON as text; errors become tool results.
func run[In any](d deps, name string, fn func(ctx context.Context, c *graph.Client, in In) (any, error)) mcp.ToolHandlerFor[In, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		text, err := exec(ctx, d, req, fn, in)
		d.m.Tool(ctx, name, err != nil)
		if err != nil {
			text = err.Error()
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: err != nil}, nil, nil
	}
}

func exec[In any](ctx context.Context, d deps, req *mcp.CallToolRequest, fn func(context.Context, *graph.Client, In) (any, error), in In) (string, error) {
	raw := ""
	if req.Extra != nil {
		raw = resource.RawToken(req.Extra.TokenInfo)
	}
	if raw == "" {
		return "", errors.New("missing caller token")
	}
	gt, err := d.obo.Token(ctx, raw)
	if err != nil {
		return "", err
	}
	out, err := fn(ctx, graph.NewClient(d.graphURL, gt, d.hc, d.m), in)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // match Node's JSON.stringify
	if err := enc.Encode(out); err != nil {
		return "", err
	}
	return string(bytes.TrimRight(b.Bytes(), "\n")), nil
}
