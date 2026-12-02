import { fromGraphDue, toGraphDue, type GraphDateTime } from "./dates.js";
import { graph, graphAll } from "./graph.js";
import { resolveList, type ListRef, type TaskList } from "./resolve.js";

export type Importance = "low" | "normal" | "high";
export type Status = "notStarted" | "inProgress" | "completed" | "waitingOnOthers" | "deferred";
type GraphTask = { id: string; title: string; status: Status; importance: Importance; dueDateTime?: GraphDateTime };
type GraphChecklistItem = { id: string; displayName: string; isChecked: boolean };

export type NewTask = {
  title: string;
  body?: string;
  dueDate?: string;
  importance?: Importance;
  checklist?: string[];
  linkedUrl?: string;
};
export type TaskPatch = Partial<Omit<NewTask, "checklist" | "linkedUrl">> & { status?: Status };

const e = encodeURIComponent;
const tasksPath = (listId: string) => `/me/todo/lists/${e(listId)}/tasks`;
const taskPath = (listId: string, taskId: string) => `${tasksPath(listId)}/${e(taskId)}`;
const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

const compactList = ({ id, displayName, wellknownListName }: TaskList) => ({ id, displayName, wellknownListName });
const compactItem = (c: GraphChecklistItem) => ({ id: c.id, name: c.displayName, checked: c.isChecked });
const compactTask = (t: GraphTask, list?: string) => ({
  id: t.id,
  title: t.title,
  status: t.status,
  due: fromGraphDue(t.dueDateTime),
  importance: t.importance,
  list,
});

function toGraphFields(p: TaskPatch) {
  return {
    title: p.title,
    body: p.body === undefined ? undefined : { content: p.body, contentType: "text" },
    dueDateTime: p.dueDate === undefined ? undefined : toGraphDue(p.dueDate),
    importance: p.importance,
    status: p.status,
  };
}

const allLists = () => graphAll<TaskList>("/me/todo/lists");
const getList = async (ref: ListRef) => resolveList(await allLists(), ref);

export async function listLists() {
  return (await allLists()).map(compactList);
}

export async function createList(displayName: string) {
  const name = displayName.trim();
  const existing = (await allLists()).find((l) => l.displayName.toLowerCase() === name.toLowerCase());
  if (existing) return { ...compactList(existing), created: false };
  return { ...compactList(await graph<TaskList>("/me/todo/lists", { method: "POST", body: { displayName: name } })), created: true };
}

export async function listTasks(ref: ListRef, status: Status | "all" | "open" = "open", top = 50) {
  const list = await getList(ref);
  const q = new URLSearchParams({ $top: String(Math.min(top, 100)) });
  if (status === "open") q.set("$filter", "status ne 'completed'");
  else if (status !== "all") q.set("$filter", `status eq '${status}'`);
  const tasks = await graphAll<GraphTask>(`${tasksPath(list.id)}?${q}`, top);
  return { list: { id: list.id, name: list.displayName }, count: tasks.length, tasks: tasks.map((t) => compactTask(t)) };
}

async function createInList(list: TaskList, t: NewTask) {
  const created = await graph<GraphTask>(tasksPath(list.id), {
    method: "POST",
    body: {
      ...toGraphFields(t),
      linkedResources: t.linkedUrl ? [{ webUrl: t.linkedUrl, applicationName: "Claude Code", displayName: t.linkedUrl }] : undefined,
    },
  });
  const checklist = [];
  const errors: string[] = [];
  // Sequential so the item order in To Do matches the input order.
  for (const name of t.checklist ?? []) {
    try {
      const item = await graph<GraphChecklistItem>(`${taskPath(list.id, created.id)}/checklistItems`, { method: "POST", body: { displayName: name } });
      checklist.push(compactItem(item));
    } catch (err) {
      errors.push(`checklist item "${name}": ${errMsg(err)}`);
    }
  }
  return { ...compactTask(created, list.displayName), checklist: checklist.length ? checklist : undefined, errors: errors.length ? errors : undefined };
}

export async function createTask(ref: ListRef, t: NewTask) {
  return createInList(await getList(ref), t);
}

export async function createTasks(ref: ListRef, tasks: NewTask[]) {
  const list = await getList(ref);
  const results = [];
  for (const t of tasks) {
    try {
      results.push(await createInList(list, t));
    } catch (err) {
      results.push({ title: t.title, error: errMsg(err) });
    }
  }
  return { list: { id: list.id, name: list.displayName }, created: results.filter((r) => !("error" in r)).length, failed: results.filter((r) => "error" in r).length, results };
}

export async function updateTask(ref: ListRef, taskId: string, patch: TaskPatch) {
  const list = await getList(ref);
  const t = await graph<GraphTask>(taskPath(list.id, taskId), { method: "PATCH", body: toGraphFields(patch) });
  return compactTask(t, list.displayName);
}

export async function addChecklistItem(ref: ListRef, taskId: string, displayName: string) {
  const list = await getList(ref);
  return compactItem(await graph(`${taskPath(list.id, taskId)}/checklistItems`, { method: "POST", body: { displayName } }));
}

export async function toggleChecklistItem(ref: ListRef, taskId: string, item: { checklistItemId?: string; itemName?: string }, checked?: boolean) {
  if (!item.checklistItemId === !item.itemName) throw new Error("Pass exactly one of checklistItemId or itemName.");
  const list = await getList(ref);
  const path = `${taskPath(list.id, taskId)}/checklistItems`;
  const items = await graphAll<GraphChecklistItem>(path);
  const hits = items.filter((c) => (item.checklistItemId ? c.id === item.checklistItemId : c.displayName.toLowerCase() === item.itemName!.trim().toLowerCase()));
  if (hits.length !== 1) {
    const what = item.checklistItemId ?? item.itemName;
    throw new Error(`${hits.length ? "Several" : "No"} checklist items match "${what}". Items: ${items.map((c) => `"${c.displayName}"`).join(", ") || "none"}.`);
  }
  const updated = await graph<GraphChecklistItem>(`${path}/${e(hits[0].id)}`, { method: "PATCH", body: { isChecked: checked ?? !hits[0].isChecked } });
  return compactItem(updated);
}
