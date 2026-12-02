export type TaskList = { id: string; displayName: string; wellknownListName?: string };
export type ListRef = { listId?: string; listName?: string };

export function resolveList(lists: TaskList[], { listId, listName }: ListRef): TaskList {
  if (!listId === !listName) throw new Error("Pass exactly one of listId or listName.");
  if (listId) {
    const hit = lists.find((l) => l.id === listId);
    if (!hit) throw new Error(`No list with id "${listId}".`);
    return hit;
  }
  const q = listName!.trim().toLowerCase();
  const names = (ls: TaskList[]) => ls.map((l) => `"${l.displayName}"`).join(", ");
  const exact = lists.filter((l) => l.displayName.toLowerCase() === q);
  if (exact.length === 1) return exact[0];
  if (exact.length > 1) throw new Error(`List name "${listName}" is ambiguous: ${exact.length} lists share it. Use listId.`);
  const prefix = lists.filter((l) => l.displayName.toLowerCase().startsWith(q));
  if (prefix.length === 1) return prefix[0];
  if (prefix.length > 1) throw new Error(`List name "${listName}" matches several lists: ${names(prefix)}.`);
  throw new Error(`No list matches "${listName}". Available: ${names(lists) || "none"}.`);
}
