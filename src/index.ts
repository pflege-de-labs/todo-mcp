#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as todo from "./todo.js";

const server = new McpServer({ name: "ms-todo", version: "0.1.0" });

const listRef = {
  listId: z.string().optional().describe("Task list id. Pass this or listName."),
  listName: z.string().optional().describe("Task list name: case-insensitive exact match, else unique prefix. Pass this or listId."),
};
const taskId = z.string().describe("Task id from todo_list_tasks or todo_create_task.");
const dueDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/).describe("Due date YYYY-MM-DD (Europe/Berlin).");
const importance = z.enum(["low", "normal", "high"]);
const newTask = {
  title: z.string().min(1),
  body: z.string().optional().describe("Plain-text note."),
  dueDate: dueDate.optional(),
  importance: importance.optional(),
  checklist: z.array(z.string().min(1)).optional().describe("Checklist (sub-step) item names."),
  linkedUrl: z.string().url().optional().describe("URL to attach, e.g. a Jira ticket or PR."),
};

// Errors become readable tool results instead of protocol errors.
const run =
  <A>(fn: (args: A) => Promise<unknown>) =>
  async (args: A) => {
    try {
      return { content: [{ type: "text" as const, text: JSON.stringify(await fn(args)) }] };
    } catch (err) {
      return { content: [{ type: "text" as const, text: err instanceof Error ? err.message : String(err) }], isError: true };
    }
  };

server.registerTool(
  "todo_list_lists",
  { description: "List all Microsoft To Do task lists (id, displayName, wellknownListName)." },
  run(() => todo.listLists()),
);

server.registerTool(
  "todo_create_list",
  {
    description: "Create a task list. If a list with the same name (case-insensitive) exists, returns it with created=false instead.",
    inputSchema: { displayName: z.string().min(1) },
  },
  run(({ displayName }) => todo.createList(displayName)),
);

server.registerTool(
  "todo_list_tasks",
  {
    description: "List tasks of one list. Default: open tasks only (everything not completed).",
    inputSchema: {
      ...listRef,
      status: z.enum(["notStarted", "inProgress", "completed", "all"]).optional().describe("Filter; omit for open tasks."),
      top: z.number().int().min(1).max(1000).optional().describe("Max tasks to return, default 50."),
    },
  },
  run(({ listId, listName, status, top }) => todo.listTasks({ listId, listName }, status ?? "open", top ?? 50)),
);

server.registerTool(
  "todo_create_task",
  { description: "Create one task, with optional note, due date, importance, checklist items and a linked URL.", inputSchema: { ...listRef, ...newTask } },
  run(({ listId, listName, ...t }) => todo.createTask({ listId, listName }, t)),
);

server.registerTool(
  "todo_create_tasks",
  {
    description: "Create several tasks in one list in one call. Returns per-task results; one failure does not stop the rest.",
    inputSchema: { ...listRef, tasks: z.array(z.object(newTask)).min(1) },
  },
  run(({ listId, listName, tasks }) => todo.createTasks({ listId, listName }, tasks)),
);

server.registerTool(
  "todo_update_task",
  {
    description: "Update fields of a task. Only the given fields change.",
    inputSchema: {
      ...listRef,
      taskId,
      title: z.string().min(1).optional(),
      body: z.string().optional().describe("Replaces the note."),
      dueDate: dueDate.optional(),
      importance: importance.optional(),
      status: z.enum(["notStarted", "inProgress", "completed", "waitingOnOthers", "deferred"]).optional(),
    },
  },
  run(({ listId, listName, taskId, ...patch }) => todo.updateTask({ listId, listName }, taskId, patch)),
);

server.registerTool(
  "todo_complete_task",
  { description: "Mark a task completed.", inputSchema: { ...listRef, taskId } },
  run(({ listId, listName, taskId }) => todo.updateTask({ listId, listName }, taskId, { status: "completed" })),
);

server.registerTool(
  "todo_add_checklist_item",
  { description: "Add a checklist item to a task.", inputSchema: { ...listRef, taskId, displayName: z.string().min(1) } },
  run(({ listId, listName, taskId, displayName }) => todo.addChecklistItem({ listId, listName }, taskId, displayName)),
);

server.registerTool(
  "todo_toggle_checklist_item",
  {
    description: "Check or uncheck a checklist item, found by id or by exact name (case-insensitive). Without `checked` it flips the current state.",
    inputSchema: {
      ...listRef,
      taskId,
      checklistItemId: z.string().optional().describe("Pass this or itemName."),
      itemName: z.string().optional(),
      checked: z.boolean().optional(),
    },
  },
  run(({ listId, listName, taskId, checklistItemId, itemName, checked }) =>
    todo.toggleChecklistItem({ listId, listName }, taskId, { checklistItemId, itemName }, checked),
  ),
);

await server.connect(new StdioServerTransport());
console.error("ms-todo MCP server running on stdio");
