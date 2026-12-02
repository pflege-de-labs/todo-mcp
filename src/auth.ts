import { PublicClientApplication, type ICachePlugin } from "@azure/msal-node";
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const SCOPES = ["Tasks.ReadWrite", "offline_access", "User.Read"];
// Derived from the module location because Claude Code starts the server from arbitrary cwds.
export const PROJECT_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
export const CACHE_DIR = join(homedir(), ".config", "mcp-ms-todo");
export const CACHE_FILE = join(CACHE_DIR, "token-cache.json");

export class NotAuthenticatedError extends Error {
  constructor() {
    super(`Not authenticated – run \`npm run login\` in ${PROJECT_ROOT}`);
  }
}

export const cachePlugin: ICachePlugin = {
  // Re-read on every access: `npm run login` writes the cache from a separate process.
  async beforeCacheAccess(ctx) {
    try {
      ctx.tokenCache.deserialize(await readFile(CACHE_FILE, "utf8"));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
  },
  async afterCacheAccess(ctx) {
    if (!ctx.cacheHasChanged) return;
    await mkdir(CACHE_DIR, { recursive: true, mode: 0o700 });
    await chmod(CACHE_DIR, 0o700);
    await writeFile(CACHE_FILE, ctx.tokenCache.serialize(), { mode: 0o600 });
    // mode above only applies on creation and is umask-filtered.
    await chmod(CACHE_FILE, 0o600);
  },
};

let pca: PublicClientApplication | undefined;

export function getClient(): PublicClientApplication {
  const clientId = process.env.MSTODO_CLIENT_ID;
  if (!clientId) throw new Error("MSTODO_CLIENT_ID is not set. See README → Configuration.");
  const tenant = process.env.MSTODO_TENANT_ID || "organizations";
  pca ??= new PublicClientApplication({
    auth: { clientId, authority: `https://login.microsoftonline.com/${tenant}` },
    cache: { cachePlugin },
  });
  return pca;
}

export async function getToken(): Promise<string> {
  const client = getClient();
  try {
    const [account] = await client.getTokenCache().getAllAccounts();
    if (!account) throw new NotAuthenticatedError();
    return (await client.acquireTokenSilent({ account, scopes: SCOPES })).accessToken;
  } catch {
    // Never surface MSAL or cache-parse errors: they can quote account or token data.
    throw new NotAuthenticatedError();
  }
}
