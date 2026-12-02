import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/auth.js", async (orig) => ({ ...(await orig<object>()), getToken: async () => "test-token" }));

const { graph, graphAll, graphErrorMessage, retryDelayMs, BASE } = await import("../src/graph.js");
const { createTask } = await import("../src/todo.js");

const json = (status: number, body?: unknown, headers: Record<string, string> = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), { status, headers });

afterEach(() => vi.unstubAllGlobals());

describe("graphErrorMessage", () => {
  it("maps auth, consent, not-found and throttling", () => {
    expect(graphErrorMessage(401)).toMatch(/npm run login/);
    expect(graphErrorMessage(403)).toMatch(/consent/);
    expect(graphErrorMessage(404, "Item not found")).toMatch(/Not found \(404\).*Item not found/);
    expect(graphErrorMessage(429, undefined, "12")).toMatch(/12 seconds/);
    expect(graphErrorMessage(503)).toMatch(/service error \(503\)/);
    expect(graphErrorMessage(400, "Invalid filter")).toBe("Microsoft Graph error 400: Invalid filter.");
  });
});

describe("retryDelayMs", () => {
  it("honours Retry-After, defaults to 1s and caps at 30s", () => {
    expect(retryDelayMs("3")).toBe(3000);
    expect(retryDelayMs(null)).toBe(1000);
    expect(retryDelayMs("garbage")).toBe(1000);
    expect(retryDelayMs("3600")).toBe(30000);
  });
});

describe("graph", () => {
  it("retries once on 429, then succeeds", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(json(429, {}, { "Retry-After": "0" })).mockResolvedValueOnce(json(200, { ok: 1 }));
    vi.stubGlobal("fetch", fetch);
    expect(await graph("/me")).toEqual({ ok: 1 });
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe("Bearer test-token");
  });
  it("gives up after the second 429 with a readable error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(429, {}, { "Retry-After": "0" })));
    await expect(graph("/me")).rejects.toThrow(/Rate limited/);
  });
  it("maps Graph error bodies without leaking the payload", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(404, { error: { code: "x", message: "gone", innerError: { secret: 1 } } })));
    await expect(graph("/me/todo/lists/bad")).rejects.toThrow("Not found (404): the list, task or checklist item id does not exist: gone.");
  });
  it("follows nextLink up to the limit", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json(200, { value: [1, 2], "@odata.nextLink": `${BASE}/me/todo/lists?$skip=2` }))
      .mockResolvedValueOnce(json(200, { value: [3, 4], "@odata.nextLink": `${BASE}/me/todo/lists?$skip=4` }));
    vi.stubGlobal("fetch", fetch);
    expect(await graphAll("/me/todo/lists", 3)).toEqual([1, 2, 3]);
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it("refuses to send the token to non-Graph nextLinks", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, { value: [1], "@odata.nextLink": "https://evil.example/x" })));
    await expect(graphAll("/me/todo/lists")).rejects.toThrow(/non-Graph/);
  });
});

describe("createTask", () => {
  it("creates the task with linkedResource, then checklist items, and reports partial failures", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json(200, { value: [{ id: "L1", displayName: "Work" }] }))
      .mockResolvedValueOnce(json(201, { id: "T1", title: "Ship", status: "notStarted", importance: "high", dueDateTime: { dateTime: "2026-12-23T23:00:00.0000000", timeZone: "UTC" } }))
      .mockResolvedValueOnce(json(201, { id: "C1", displayName: "a", isChecked: false }))
      .mockResolvedValueOnce(json(500, {}));
    vi.stubGlobal("fetch", fetch);
    const res = await createTask({ listName: "work" }, { title: "Ship", dueDate: "2026-12-24", importance: "high", checklist: ["a", "b"], linkedUrl: "https://jira.example/X-1" });
    expect(res).toEqual({
      id: "T1",
      title: "Ship",
      status: "notStarted",
      due: "2026-12-24",
      importance: "high",
      list: "Work",
      checklist: [{ id: "C1", name: "a", checked: false }],
      errors: ['checklist item "b": Microsoft Graph service error (500). Try again later.'],
    });
    const [url, init] = fetch.mock.calls[1];
    expect(url).toBe(`${BASE}/me/todo/lists/L1/tasks`);
    expect(JSON.parse(init.body)).toMatchObject({
      dueDateTime: { dateTime: "2026-12-24T00:00:00", timeZone: "Europe/Berlin" },
      linkedResources: [{ webUrl: "https://jira.example/X-1", applicationName: "Claude Code" }],
    });
    expect(fetch.mock.calls[2][0]).toBe(`${BASE}/me/todo/lists/L1/tasks/T1/checklistItems`);
  });
});
