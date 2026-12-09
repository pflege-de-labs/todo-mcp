// Package server builds the MCP server and its tools.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pflege-de-labs/todo-mcp/internal/graph"
	"github.com/pflege-de-labs/todo-mcp/internal/resource"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
	"github.com/pflege-de-labs/todo-mcp/internal/todo"
)

type deps struct {
	obo      *graph.OBO
	app      *graph.AppToken // nil unless EMA is enabled
	graphURL string
	hc       *http.Client
	m        *telemetry.Metrics
}

func New(obo *graph.OBO, app *graph.AppToken, graphURL string, hc *http.Client, m *telemetry.Metrics, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "ms-todo", Version: version}, nil)
	d := deps{obo, app, graphURL, hc, m}
	add(s, d, readOnly, "todo_list_lists", "List all Microsoft To Do task lists (id, displayName, wellknownListName).",
		func(ctx context.Context, c *graph.Client, _ any) (any, error) { return todo.ListLists(ctx, c) })
	add(s, d, additive, "todo_create_list", "Create a task list. If a list with the same name (case-insensitive) exists, returns it with created=false instead.",
		wrap(todo.CreateList))
	add(s, d, readOnly, "todo_list_tasks", "List tasks of one list. Default: open tasks only (everything not completed).",
		wrap(todo.ListTasks))
	add(s, d, additive, "todo_create_task", fmt.Sprintf("Create one task, with optional note, due date, importance, up to %d checklist items and a linked URL.", todo.MaxWrites-1),
		wrap(todo.CreateTask))
	add(s, d, additive, "todo_create_tasks", fmt.Sprintf("Create several tasks in one list in one call, at most %d tasks plus checklist items. Returns per-task results; one failure does not stop the rest.", todo.MaxWrites),
		wrap(todo.CreateTasks))
	add(s, d, nil, "todo_update_task", "Update fields of a task. Only the given fields change.",
		wrap(todo.UpdateTask))
	add(s, d, nil, "todo_complete_task", "Mark a task completed.",
		wrap(todo.CompleteTask))
	add(s, d, additive, "todo_add_checklist_item", "Add a checklist item to a task.",
		wrap(todo.AddChecklistItem))
	add(s, d, nil, "todo_toggle_checklist_item", "Check or uncheck a checklist item, found by id or by exact name (case-insensitive). Without `checked` it flips the current state.",
		wrap(todo.ToggleChecklistItem))
	add(s, d, destructive, "todo_delete_list", "Delete a task list and all its tasks; this cannot be undone. Takes the exact list name (case-insensitive, no prefixes); built-in lists (Tasks, Flagged Emails) and names shared by several lists are refused.",
		wrap(todo.DeleteList))
	return s
}

// Unannotated tools count as possibly destructive (MCP spec default): update, complete and toggle change existing data.
var (
	readOnly    = &mcp.ToolAnnotations{ReadOnlyHint: true}
	additive    = &mcp.ToolAnnotations{DestructiveHint: new(false)}
	destructive = &mcp.ToolAnnotations{DestructiveHint: new(true)}
)

type toolFunc[In any] func(ctx context.Context, c *graph.Client, in In) (any, error)

func add[In any](s *mcp.Server, d deps, ann *mcp.ToolAnnotations, name, desc string, fn toolFunc[In]) {
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: desc, Annotations: ann}, run(d, name, fn))
}

// wrap adapts a typed todo operation to the any-returning tool signature.
func wrap[In, Out any](fn func(context.Context, *graph.Client, In) (Out, error)) toolFunc[In] {
	return func(ctx context.Context, c *graph.Client, in In) (any, error) { return fn(ctx, c, in) }
}

// run exchanges the caller token, calls fn and returns its JSON as text; errors become tool results.
func run[In any](d deps, name string, fn toolFunc[In]) mcp.ToolHandlerFor[In, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		text, err := exec(ctx, d, req, fn, in)
		d.m.Tool(ctx, name, err != nil)
		if err != nil {
			text = err.Error()
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: err != nil}, nil, nil
	}
}

func exec[In any](ctx context.Context, d deps, req *mcp.CallToolRequest, fn toolFunc[In], in In) (string, error) {
	c, err := client(ctx, d, req)
	if err != nil {
		return "", err
	}
	out, err := fn(ctx, c, in)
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

// client picks the Graph identity: on-behalf-of the caller, or app-only scoped to the EMA user.
func client(ctx context.Context, d deps, req *mcp.CallToolRequest) (*graph.Client, error) {
	if req.Extra == nil {
		return nil, errors.New("missing caller token")
	}
	if oid := resource.EMAUser(req.Extra.TokenInfo); oid != "" {
		if d.app == nil {
			return nil, errors.New("automatic connection is disabled on this server")
		}
		t, err := d.app.Token(ctx)
		if err != nil {
			return nil, err
		}
		return graph.NewClient(d.graphURL, t, d.hc, d.m).ForUser(oid), nil
	}
	raw := resource.RawToken(req.Extra.TokenInfo)
	if raw == "" {
		return nil, errors.New("missing caller token")
	}
	t, err := d.obo.Token(ctx, raw)
	if err != nil {
		return nil, err
	}
	return graph.NewClient(d.graphURL, t, d.hc, d.m), nil
}
