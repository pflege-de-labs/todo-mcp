import { getToken, PROJECT_ROOT } from "./auth.js";
import { TZ } from "./dates.js";

export const BASE = "https://graph.microsoft.com/v1.0";
const MAX_RETRY_SECONDS = 30;

export class GraphError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export function retryDelayMs(retryAfter: string | null): number {
  const s = retryAfter ? Number(retryAfter) : NaN;
  return Math.min(Number.isFinite(s) && s >= 0 ? s : 1, MAX_RETRY_SECONDS) * 1000;
}

export function graphErrorMessage(status: number, graphMessage?: string, retryAfter?: string | null): string {
  const detail = graphMessage ? `: ${graphMessage}` : "";
  switch (status) {
    case 401:
      return `Microsoft Graph rejected the token (401). Run \`npm run login\` in ${PROJECT_ROOT}.`;
    case 403:
      return `Access denied (403): the app lacks consent for Tasks.ReadWrite, or your tenant requires admin consent. Re-run \`npm run login\` or ask an admin to grant consent${detail}.`;
    case 404:
      return `Not found (404): the list, task or checklist item id does not exist${detail}.`;
    case 429:
      return `Rate limited by Microsoft Graph (429), still throttled after one retry. Try again in ${retryAfter ?? "a few"} seconds.`;
    default:
      return status >= 500 ? `Microsoft Graph service error (${status}). Try again later.` : `Microsoft Graph error ${status}${detail}.`;
  }
}

export async function graph<T = any>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const url = path.startsWith("https://") ? path : BASE + path;
  // nextLink comes from the response; never send the token anywhere else.
  if (!url.startsWith(BASE + "/")) throw new Error(`Refusing to call non-Graph URL ${url}`);
  const send = async () =>
    fetch(url, {
      method: init.method ?? "GET",
      headers: {
        Authorization: `Bearer ${await getToken()}`,
        "Content-Type": "application/json",
        Prefer: `outlook.timezone="${TZ}"`,
      },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    });
  let res = await send();
  if (res.status === 429) {
    await new Promise((r) => setTimeout(r, retryDelayMs(res.headers.get("Retry-After"))));
    res = await send();
  }
  if (!res.ok) {
    const msg = await res
      .json()
      .then((b: any) => b?.error?.message as string | undefined)
      .catch(() => undefined);
    throw new GraphError(res.status, graphErrorMessage(res.status, msg, res.headers.get("Retry-After")));
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export async function graphAll<T>(path: string, limit = Infinity): Promise<T[]> {
  const out: T[] = [];
  let next: string | undefined = path;
  while (next && out.length < limit) {
    const page: { value: T[]; "@odata.nextLink"?: string } = await graph(next);
    out.push(...page.value);
    next = page["@odata.nextLink"];
  }
  return out.slice(0, limit);
}
