# Claude org-wide automatic connection (EMA)

Optional and **off by default** (`EMA_ENABLED`). When it is on, a Claude Team/Enterprise admin can connect the server once for every member: members never sign in to Microsoft. Decision record: [ADR 0001](adr/0001-app-only-graph-for-claude-org-connect.md).

## How it works

1. Claude registers a client by DCR with redirect `https://claude.ai/idjag-noop`; the server accepts that redirect only while EMA is on.
2. For each member, Claude signs a short-lived assertion (ID-JAG, `typ: oauth-id-jag+jwt`) that names the member's Claude email and posts it to `/token` as a `urn:ietf:params:oauth:grant-type:jwt-bearer` grant.
3. The server checks the assertion ([internal/ema/verify.go](../internal/ema/verify.go)): the issuer is one of `EMA_TRUSTED_ISSUERS` exactly, keys come from that issuer's discovery document, ES256/RS256 only, `typ`, `aud` = this server's issuer, `client_id` = the requesting client, `sub`, `email`, time (60 s skew) and `jti` replay. A `resource` other than this server's `/mcp` gets `invalid_target`.
4. It maps the email to an Entra user ([internal/ema/directory.go](../internal/ema/directory.go)): the domain is in `EMA_EMAIL_DOMAINS`; exactly one user has that `mail` or `userPrincipalName`; that user is enabled, a `Member` (not a guest), and in group `EMA_GROUP_ID` (transitively).
5. It returns a one-hour access token, sealed with `STATE_KEY`, that holds only the user's object id. It issues no refresh token: Claude sends a new assertion when the token expires.
6. Tool calls with that token use an **app-only** Graph token of a separate app and address `/users/{object id}/todo/...`, never `/me`.

The normal per-user sign-in keeps working unchanged next to it.

## Risks: read before enabling

| Risk | What it means | Mitigation here |
|---|---|---|
| Tenant-wide access | The EMA app holds `Tasks.ReadWrite.All`: its secret can read and change **every** user's To Do. The server code is the only thing that picks the user. | A separate app registration, so the normal app's secret stays per-user. Rotate the secret. One code path chooses `/users/{oid}` from the sealed token; tools take no user argument. |
| Trust moves from Entra to Claude | Claude only confirms membership of your Claude org and the account's email. Entra sign-in, MFA and Conditional Access are **not** applied. | Pin your own org's issuer. Allow only your domains. Require the security group. |
| Wrong person behind an email | Whoever holds a Claude account with an address gets that address's Entra user. Example: a former employee still in the Claude org, whose old address now belongs to someone else. | Remove leavers from the Claude org. Keep the group curated. Lookups need exactly one enabled member. |
| Delayed revocation | A token stays valid for up to 1 h after the user is removed from the Claude org, disabled in Entra, or removed from the group. | 1 h lifetime. Setting `EMA_ENABLED=false` rejects all EMA tokens at once. |
| Replay | `jti` is remembered per pod. With more replicas, a stolen assertion could be replayed on another pod within about 105 s. | The chart refuses `ema.enabled` unless `replicaCount: 1`. Pods overlap briefly during a rollout. |
| Microsoft API gaps | Microsoft's docs list app-only *delete list* as "Not supported" and give only `Tasks.Read.All` for *list lists*. | Run the [smoke test](#verify-before-rollout). Unsupported calls fail as tool errors; nothing falls back to other users. |
| Shared throttling | All EMA users share one app's Graph quota. | None; watch for 429s in `todo_mcp` upstream metrics. |

Logs record the Entra object id and Claude `sub` for every issued token (`msg=ema token`), never the email or token. Rejections log `oauth failed` with `check=<step>`.

## Microsoft Entra setup

1. **App registrations → New registration**, for example "todo-mcp EMA", single tenant, **no redirect URI**. Do not add application permissions to the existing todo-mcp app.
2. **Certificates & secrets → New client secret.** Store it as `EMA_CLIENT_SECRET` in the Secret named by `existingSecret`.
3. **API permissions → Microsoft Graph → Application permissions:**
   - `Tasks.ReadWrite.All`: To Do of any user
   - `User.Read.All`: find the user by email and read `accountEnabled` and `userType`
   - `GroupMember.Read.All`: `checkMemberGroups`

   Then **Grant admin consent**.
4. Create a **security group** for the people allowed to use the automatic connection, and note its **Object ID** (`EMA_GROUP_ID`).

## Server configuration

| Env | Chart value | Content |
|---|---|---|
| `EMA_ENABLED` | `ema.enabled` | `true` to enable; default off |
| `EMA_TRUSTED_ISSUERS` | `ema.trustedIssuers` | Comma list of exact Claude issuer URLs, `https://identity.anthropic.com/issuers/<id>` |
| `EMA_EMAIL_DOMAINS` | `ema.emailDomains` | Comma list, e.g. `pflege.de` (exact match, subdomains not included) |
| `EMA_GROUP_ID` | `ema.groupID` | Object id of the security group |
| `EMA_CLIENT_ID` | `ema.clientID` | Client id of the EMA app |
| `EMA_CLIENT_SECRET` | Secret key `EMA_CLIENT_SECRET` | Its secret |

The server refuses to start when `EMA_ENABLED=true` and any of these is missing or malformed. The chart also requires `replicaCount: 1`.

## Claude setup

1. Organization settings → Connectors → the connector → set up the automatic connection (managed authorization) and choose the **Claude-issued** identity source.
2. Copy the **Issuer URL** into `EMA_TRUSTED_ISSUERS` and deploy.
3. Leave **Tenant ID** (Mandanten-ID) empty; this server serves one Entra tenant.
4. **Test connection.** A failed step shows the server's `error_description`. The server log names the failing check.

Claude's docs say this flow registers clients by Client ID Metadata Document rather than DCR. In practice Claude used DCR against this server, which doesn't advertise CIMD. If Claude stops doing that, the server needs CIMD support.

## Verify before rollout

With the EMA app's credentials and a test user's object id (`OID`):

```sh
T=$(curl -s https://login.microsoftonline.com/$TENANT/oauth2/v2.0/token \
  -d grant_type=client_credentials -d client_id=$EMA_CLIENT_ID \
  --data-urlencode client_secret=$EMA_CLIENT_SECRET -d scope=https://graph.microsoft.com/.default | jq -r .access_token)
G=https://graph.microsoft.com/v1.0/users/$OID/todo/lists
curl -s -H "Authorization: Bearer $T" $G | jq '.value[].displayName'                     # list lists
L=$(curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"displayName":"ema-smoke"}' $G | jq -r .id)
curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"title":"t"}' $G/$L/tasks | jq .id
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE -H "Authorization: Bearer $T" $G/$L     # 204 = delete works
```

Then in Claude, check three things:
- **Test connection** passes.
- A member outside the group gets `access_denied`.
- The log shows `ema token` with the expected object id.

## Turning it off

Set `EMA_ENABLED=false` and deploy. The grant disappears from the metadata, and every EMA token is rejected on the next request. To remove the tenant-wide access itself, revoke the admin consent of the EMA app or delete the app.
