import { chmod, mkdtemp, readFile, stat, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it, vi } from "vitest";

let home: string;
let auth: typeof import("../src/auth.js");
const ctx = (data: string) => ({ cacheHasChanged: true, tokenCache: { serialize: () => data } }) as any;
const mode = async (p: string) => (await stat(p)).mode & 0o777;

beforeAll(async () => {
  home = await mkdtemp(join(tmpdir(), "mstodo-"));
  vi.stubEnv("HOME", home); // CACHE_DIR is computed at import time
  auth = await import("../src/auth.js");
});

describe("token cache file", () => {
  it("creates dir 0700 and file 0600", async () => {
    await auth.cachePlugin.afterCacheAccess(ctx("{}"));
    expect(auth.CACHE_FILE.startsWith(home)).toBe(true);
    expect(await mode(auth.CACHE_DIR)).toBe(0o700);
    expect(await mode(auth.CACHE_FILE)).toBe(0o600);
  });
  it("tightens pre-existing loose permissions", async () => {
    await chmod(auth.CACHE_DIR, 0o755);
    await writeFile(auth.CACHE_FILE, "old", { mode: 0o644 });
    await chmod(auth.CACHE_FILE, 0o644);
    await auth.cachePlugin.afterCacheAccess(ctx('{"x":1}'));
    expect(await mode(auth.CACHE_DIR)).toBe(0o700);
    expect(await mode(auth.CACHE_FILE)).toBe(0o600);
    expect(await readFile(auth.CACHE_FILE, "utf8")).toBe('{"x":1}');
  });
  it("hides a corrupt cache behind the not-authenticated error", async () => {
    vi.stubEnv("MSTODO_CLIENT_ID", "00000000-0000-0000-0000-000000000000");
    await mkdir(auth.CACHE_DIR, { recursive: true });
    await writeFile(auth.CACHE_FILE, '{"AccessToken": "eyJsecret');
    await expect(auth.getToken()).rejects.toThrow(/^Not authenticated – run `npm run login` in /);
  });
});
