import { CACHE_FILE, getClient, SCOPES } from "./auth.js";

try {
  const res = await getClient().acquireTokenByDeviceCode({
    scopes: SCOPES,
    // MSAL calls back with an empty object when Entra rejects the request.
    deviceCodeCallback: (r) => r?.message && console.error(r.message),
  });
  console.error(`Logged in as ${res?.account?.username ?? "unknown"}. Token cache: ${CACHE_FILE}`);
} catch (e) {
  const code = (e as { errorCode?: string }).errorCode;
  console.error(`Login failed${code ? ` (${code})` : ""}: ${e instanceof Error ? e.message.split("\n")[0] : e}`);
  console.error("Check MSTODO_CLIENT_ID, MSTODO_TENANT_ID and that the app has \"Allow public client flows\" = Yes.");
  process.exit(1);
}
