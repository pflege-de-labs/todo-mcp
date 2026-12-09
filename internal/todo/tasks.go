package todo

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/pflege-de-labs/todo-mcp/internal/graph"
)

// MaxWrites caps the Graph writes (tasks plus checklist items) of one create call: they run one after another
// and must finish within the 55 s /mcp deadline.
// shortcut: sized from an assumed ~0.5 s per Graph write; revisit once graph latency metrics include writes.
const MaxWrites = 50

var (
	importances = []string{"low", "normal", "high"}
	statuses    = []string{"notStarted", "inProgress", "completed", "waitingOnOthers", "deferred"}
)

type NewTask struct {
	Title      string   `json:"title" jsonschema:"Task title."`
	Body       string   `json:"body,omitempty" jsonschema:"Plain-text note."`
	DueDate    string   `json:"dueDate,omitempty" jsonschema:"Due date YYYY-MM-DD (Europe/Berlin)."`
	Importance string   `json:"importance,omitempty" jsonschema:"low, normal or high."`
	Checklist  []string `json:"checklist,omitempty" jsonschema:"Checklist (sub-step) item names."`
	LinkedURL  string   `json:"linkedUrl,omitempty" jsonschema:"URL to attach, e.g. a Jira ticket or PR."`
}

type CreateListIn struct {
	DisplayName string `json:"displayName" jsonschema:"Name of the list."`
}

type ListTasksIn struct {
	ListRef
	Status string `json:"status,omitempty" jsonschema:"notStarted, inProgress, completed or all; omit for open tasks."`
	Top    int    `json:"top,omitempty" jsonschema:"Max tasks to return (1-1000), default 50."`
}

type CreateTaskIn struct {
	ListRef
	NewTask
}

type CreateTasksIn struct {
	ListRef
	Tasks []NewTask `json:"tasks" jsonschema:"Tasks to create; at most 50 tasks plus checklist items in total."`
}

type TaskRef struct {
	ListRef
	TaskID string `json:"taskId" jsonschema:"Task id from todo_list_tasks or todo_create_task."`
}

type UpdateTaskIn struct {
	TaskRef
	Title      *string `json:"title,omitempty" jsonschema:"New title."`
	Body       *string `json:"body,omitempty" jsonschema:"Replaces the note; empty clears it."`
	DueDate    *string `json:"dueDate,omitempty" jsonschema:"Due date YYYY-MM-DD (Europe/Berlin)."`
	Importance string  `json:"importance,omitempty" jsonschema:"low, normal or high."`
	Status     string  `json:"status,omitempty" jsonschema:"notStarted, inProgress, completed, waitingOnOthers or deferred."`
}

type AddChecklistItemIn struct {
	TaskRef
	DisplayName string `json:"displayName" jsonschema:"Checklist item name."`
}

type ToggleChecklistItemIn struct {
	TaskRef
	ChecklistItemID string `json:"checklistItemId,omitempty" jsonschema:"Pass this or itemName."`
	ItemName        string `json:"itemName,omitempty" jsonschema:"Exact item name, case-insensitive."`
	Checked         *bool  `json:"checked,omitempty" jsonschema:"New state; omit to flip it."`
}

type ListInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Task struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Status     string   `json:"status"`
	Due        string   `json:"due,omitempty"`
	Importance string   `json:"importance"`
	List       string   `json:"list,omitempty"`
	Checklist  []Item   `json:"checklist,omitempty"`
	Errors     []string `json:"errors,omitempty"`
}

type Item struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Checked bool   `json:"checked"`
}

type graphTask struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Status      string    `json:"status"`
	Importance  string    `json:"importance"`
	DueDateTime *DateTime `json:"dueDateTime"`
}

type graphItem struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	IsChecked   bool   `json:"isChecked"`
}

type graphBody struct {
	Content     string `json:"content"`
	ContentType string `json:"contentType"`
}

type linkedResource struct {
	WebURL          string `json:"webUrl"`
	ApplicationName string `json:"applicationName"`
	DisplayName     string `json:"displayName"`
}

type graphFields struct {
	Title           string           `json:"title,omitempty"`
	Body            *graphBody       `json:"body,omitempty"`
	DueDateTime     *DateTime        `json:"dueDateTime,omitempty"`
	Importance      string           `json:"importance,omitempty"`
	Status          string           `json:"status,omitempty"`
	LinkedResources []linkedResource `json:"linkedResources,omitempty"`
}

func (t graphTask) compact(list string) Task {
	return Task{ID: t.ID, Title: t.Title, Status: t.Status, Due: fromGraphDue(t.DueDateTime), Importance: t.Importance, List: list}
}

func (c graphItem) compact() Item { return Item{ID: c.ID, Name: c.DisplayName, Checked: c.IsChecked} }

func tasksPath(c *graph.Client, listID string) string {
	return c.Me() + "/todo/lists/" + url.PathEscape(listID) + "/tasks"
}

func itemsPath(c *graph.Client, listID, taskID string) string {
	return tasksPath(c, listID) + "/" + url.PathEscape(taskID) + "/checklistItems"
}

func getList(ctx context.Context, c *graph.Client, ref ListRef) (List, error) {
	lists, err := ListLists(ctx, c)
	if err != nil {
		return List{}, err
	}
	return resolveList(lists, ref)
}

func oneOf(field, v string, allowed []string) error {
	if v != "" && !slices.Contains(allowed, v) {
		return fmt.Errorf("invalid %s %q, expected one of %s", field, v, strings.Join(allowed, ", "))
	}
	return nil
}

func (t NewTask) fields() (graphFields, error) {
	f := graphFields{Title: strings.TrimSpace(t.Title), Importance: t.Importance}
	if f.Title == "" {
		return f, errors.New("title must not be empty")
	}
	if err := oneOf("importance", t.Importance, importances); err != nil {
		return f, err
	}
	if t.Body != "" {
		f.Body = &graphBody{Content: t.Body, ContentType: "text"}
	}
	if t.DueDate != "" {
		d, err := toGraphDue(t.DueDate)
		if err != nil {
			return f, err
		}
		f.DueDateTime = d
	}
	if t.LinkedURL != "" {
		if u, err := url.Parse(t.LinkedURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return f, fmt.Errorf("invalid linkedUrl %q, expected an http(s) URL", t.LinkedURL)
		}
		f.LinkedResources = []linkedResource{{WebURL: t.LinkedURL, ApplicationName: "Claude", DisplayName: t.LinkedURL}}
	}
	for _, n := range t.Checklist {
		if strings.TrimSpace(n) == "" {
			return f, errors.New("checklist item names must not be empty")
		}
	}
	return f, nil
}

type CreatedList struct {
	List
	Created bool `json:"created"`
}

// CreateList returns an existing list of the same name (case-insensitive) instead of creating a duplicate.
func CreateList(ctx context.Context, c *graph.Client, in CreateListIn) (CreatedList, error) {
	name := strings.TrimSpace(in.DisplayName)
	if name == "" {
		return CreatedList{}, errors.New("displayName must not be empty")
	}
	lists, err := ListLists(ctx, c)
	if err != nil {
		return CreatedList{}, err
	}
	for _, l := range lists {
		if strings.EqualFold(l.DisplayName, name) {
			return CreatedList{List: l}, nil
		}
	}
	var l List
	err = c.Do(ctx, "POST", c.Me()+"/todo/lists", map[string]string{"displayName": name}, &l)
	return CreatedList{List: l, Created: true}, err
}

type TaskPage struct {
	List  ListInfo `json:"list"`
	Count int      `json:"count"`
	Tasks []Task   `json:"tasks"`
}

// ListTasks defaults to open tasks: everything not completed.
func ListTasks(ctx context.Context, c *graph.Client, in ListTasksIn) (TaskPage, error) {
	top := in.Top
	if top == 0 {
		top = 50
	}
	if top < 1 || top > 1000 {
		return TaskPage{}, fmt.Errorf("invalid top %d, expected 1-1000", top)
	}
	q := url.Values{"$top": {strconv.Itoa(min(top, 100))}}
	switch in.Status {
	case "":
		q.Set("$filter", "status ne 'completed'")
	case "all":
	case "notStarted", "inProgress", "completed":
		q.Set("$filter", "status eq '"+in.Status+"'")
	default:
		return TaskPage{}, fmt.Errorf("invalid status %q, expected notStarted, inProgress, completed or all", in.Status)
	}
	list, err := getList(ctx, c, in.ListRef)
	if err != nil {
		return TaskPage{}, err
	}
	gt, err := graph.All[graphTask](ctx, c, tasksPath(c, list.ID)+"?"+q.Encode(), top)
	if err != nil {
		return TaskPage{}, err
	}
	tasks := make([]Task, len(gt))
	for i, t := range gt {
		tasks[i] = t.compact("")
	}
	return TaskPage{List: ListInfo{list.ID, list.DisplayName}, Count: len(tasks), Tasks: tasks}, nil
}

func createIn(ctx context.Context, c *graph.Client, list List, t NewTask, f graphFields) (Task, error) {
	var created graphTask
	if err := c.Do(ctx, "POST", tasksPath(c, list.ID), f, &created); err != nil {
		return Task{}, err
	}
	out := created.compact(list.DisplayName)
	// Sequential so the item order in To Do matches the input order.
	for _, n := range t.Checklist {
		var it graphItem
		if err := c.Do(ctx, "POST", itemsPath(c, list.ID, created.ID), map[string]string{"displayName": n}, &it); err != nil {
			out.Errors = append(out.Errors, fmt.Sprintf("checklist item %q: %v", n, err))
			continue
		}
		out.Checklist = append(out.Checklist, it.compact())
	}
	return out, nil
}

func checkWrites(ts ...NewTask) error {
	n := len(ts)
	for _, t := range ts {
		n += len(t.Checklist)
	}
	if n > MaxWrites {
		return fmt.Errorf("%d tasks plus checklist items exceed %d per call; split into smaller calls", n, MaxWrites)
	}
	return nil
}

func CreateTask(ctx context.Context, c *graph.Client, in CreateTaskIn) (Task, error) {
	if err := checkWrites(in.NewTask); err != nil {
		return Task{}, err
	}
	f, err := in.fields()
	if err != nil {
		return Task{}, err
	}
	list, err := getList(ctx, c, in.ListRef)
	if err != nil {
		return Task{}, err
	}
	return createIn(ctx, c, list, in.NewTask, f)
}

type BatchResult struct {
	List    ListInfo `json:"list"`
	Created int      `json:"created"`
	Failed  int      `json:"failed"`
	Results []any    `json:"results"`
}

type failedTask struct {
	Title string `json:"title"`
	Error string `json:"error"`
}

// CreateTasks validates every task first, then creates them in order; one failure does not stop the rest.
func CreateTasks(ctx context.Context, c *graph.Client, in CreateTasksIn) (BatchResult, error) {
	if len(in.Tasks) == 0 {
		return BatchResult{}, errors.New("pass at least one task")
	}
	if err := checkWrites(in.Tasks...); err != nil {
		return BatchResult{}, err
	}
	fs := make([]graphFields, len(in.Tasks))
	for i, t := range in.Tasks {
		f, err := t.fields()
		if err != nil {
			return BatchResult{}, fmt.Errorf("task %d (%q): %w", i+1, t.Title, err)
		}
		fs[i] = f
	}
	list, err := getList(ctx, c, in.ListRef)
	if err != nil {
		return BatchResult{}, err
	}
	r := BatchResult{List: ListInfo{list.ID, list.DisplayName}, Results: []any{}}
	for i, t := range in.Tasks {
		task, err := createIn(ctx, c, list, t, fs[i])
		if err != nil {
			r.Failed++
			r.Results = append(r.Results, failedTask{t.Title, err.Error()})
			continue
		}
		r.Created++
		r.Results = append(r.Results, task)
	}
	return r, nil
}

// UpdateTask changes only the given fields.
func UpdateTask(ctx context.Context, c *graph.Client, in UpdateTaskIn) (Task, error) {
	f := graphFields{Importance: in.Importance, Status: in.Status}
	if err := oneOf("importance", in.Importance, importances); err != nil {
		return Task{}, err
	}
	if err := oneOf("status", in.Status, statuses); err != nil {
		return Task{}, err
	}
	if in.Title != nil {
		if f.Title = strings.TrimSpace(*in.Title); f.Title == "" {
			return Task{}, errors.New("title must not be empty")
		}
	}
	if in.Body != nil {
		f.Body = &graphBody{Content: *in.Body, ContentType: "text"}
	}
	if in.DueDate != nil {
		d, err := toGraphDue(*in.DueDate)
		if err != nil {
			return Task{}, err
		}
		f.DueDateTime = d
	}
	if in.TaskID == "" {
		return Task{}, errors.New("taskId must not be empty")
	}
	list, err := getList(ctx, c, in.ListRef)
	if err != nil {
		return Task{}, err
	}
	var t graphTask
	if err := c.Do(ctx, "PATCH", tasksPath(c, list.ID)+"/"+url.PathEscape(in.TaskID), f, &t); err != nil {
		return Task{}, err
	}
	return t.compact(list.DisplayName), nil
}

func CompleteTask(ctx context.Context, c *graph.Client, in TaskRef) (Task, error) {
	return UpdateTask(ctx, c, UpdateTaskIn{TaskRef: in, Status: "completed"})
}

func AddChecklistItem(ctx context.Context, c *graph.Client, in AddChecklistItemIn) (Item, error) {
	name := strings.TrimSpace(in.DisplayName)
	if name == "" || in.TaskID == "" {
		return Item{}, errors.New("taskId and displayName must not be empty")
	}
	list, err := getList(ctx, c, in.ListRef)
	if err != nil {
		return Item{}, err
	}
	var it graphItem
	err = c.Do(ctx, "POST", itemsPath(c, list.ID, in.TaskID), map[string]string{"displayName": name}, &it)
	return it.compact(), err
}

// ToggleChecklistItem finds the item by id or exact name; without Checked it flips the current state.
func ToggleChecklistItem(ctx context.Context, c *graph.Client, in ToggleChecklistItemIn) (Item, error) {
	if (in.ChecklistItemID == "") == (in.ItemName == "") {
		return Item{}, errors.New("pass exactly one of checklistItemId or itemName")
	}
	if in.TaskID == "" {
		return Item{}, errors.New("taskId must not be empty")
	}
	list, err := getList(ctx, c, in.ListRef)
	if err != nil {
		return Item{}, err
	}
	path := itemsPath(c, list.ID, in.TaskID)
	items, err := graph.All[graphItem](ctx, c, path, 0)
	if err != nil {
		return Item{}, err
	}
	var hits []graphItem
	for _, it := range items {
		if (in.ChecklistItemID != "" && it.ID == in.ChecklistItemID) ||
			(in.ItemName != "" && strings.EqualFold(it.DisplayName, strings.TrimSpace(in.ItemName))) {
			hits = append(hits, it)
		}
	}
	if len(hits) != 1 {
		what, n := in.ChecklistItemID+in.ItemName, "no"
		if len(hits) > 1 {
			n = "several"
		}
		return Item{}, fmt.Errorf("%s checklist items match %q, items: %s", n, what, quoted(items, func(it graphItem) string { return it.DisplayName }))
	}
	checked := !hits[0].IsChecked
	if in.Checked != nil {
		checked = *in.Checked
	}
	var it graphItem
	err = c.Do(ctx, "PATCH", path+"/"+url.PathEscape(hits[0].ID), map[string]bool{"isChecked": checked}, &it)
	return it.compact(), err
}
