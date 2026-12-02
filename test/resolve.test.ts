import { describe, expect, it } from "vitest";
import { resolveList } from "../src/resolve.js";

const lists = [
  { id: "1", displayName: "Tasks", wellknownListName: "defaultList" },
  { id: "2", displayName: "Work" },
  { id: "3", displayName: "Work Projects" },
  { id: "4", displayName: "Shopping" },
];

describe("resolveList", () => {
  it("matches exact name case-insensitively before prefix", () => {
    expect(resolveList(lists, { listName: "work" }).id).toBe("2");
  });
  it("falls back to a unique prefix", () => {
    expect(resolveList(lists, { listName: "shop" }).id).toBe("4");
    expect(resolveList(lists, { listName: "Work P" }).id).toBe("3");
  });
  it("lists candidates on ambiguous prefix", () => {
    const many = [...lists, { id: "5", displayName: "Taxes" }];
    expect(() => resolveList(many, { listName: "ta" })).toThrow(/"Tasks", "Taxes"/);
  });
  it("lists all lists when nothing matches", () => {
    expect(() => resolveList(lists, { listName: "xyz" })).toThrow(/Available: "Tasks", "Work", "Work Projects", "Shopping"/);
  });
  it("rejects duplicate exact names", () => {
    expect(() => resolveList([...lists, { id: "9", displayName: "WORK" }], { listName: "Work" })).toThrow(/ambiguous/);
  });
  it("resolves by id and rejects unknown ids", () => {
    expect(resolveList(lists, { listId: "3" }).displayName).toBe("Work Projects");
    expect(() => resolveList(lists, { listId: "nope" })).toThrow(/No list with id/);
  });
  it("requires exactly one of listId/listName", () => {
    expect(() => resolveList(lists, {})).toThrow(/exactly one/);
    expect(() => resolveList(lists, { listId: "1", listName: "Tasks" })).toThrow(/exactly one/);
  });
});
