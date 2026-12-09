# mcp-ms-todo

Local stdio MCP server that lets Claude Code manage Microsoft To Do lists and tasks through Microsoft Graph.

Tools: `todo_list_lists`, `todo_create_list`, `todo_list_tasks`, `todo_create_task`, `todo_create_tasks`,
`todo_update_task`, `todo_complete_task`, `todo_add_checklist_item`, `todo_toggle_checklist_item`. There are no delete tools.

Every tool that takes a list accepts `listId` or `listName`. Names resolve by case-insensitive exact match first, then by unique prefix.
Due dates are `YYYY-MM-DD` in Europe/Berlin.

## 1. Entra app registration

1. Go to [Entra admin center](https://entra.microsoft.com) → **App registrations** → **New registration**.
   - Name: e.g. `Claude Code To Do`.
   - Supported account types:
     - **Accounts in this organizational directory only**, for your work account.
     - **Accounts in any organizational directory and personal Microsoft accounts**, if you also want your personal account. Then set `MSTODO_TENANT_ID=common` (or `consumers` for personal accounts only).
   - Redirect URI: leave empty.
2. Copy **Application (client) ID** and **Directory (tenant) ID** from the overview page.
3. **Authentication** → **Advanced settings** → **Allow public client flows** = **Yes** → Save. The device code flow needs this; no client secret is used.
4. **API permissions** → **Add a permission** → **Microsoft Graph** → **Delegated permissions**: `Tasks.ReadWrite`, `User.Read`, `offline_access`.

### Admin consent

None of these permissions requires admin consent by default, so users can usually consent themselves at first login. But many tenants restrict user consent. You need an admin if either:

- **Enterprise applications** → **Consent and permissions** → **User consent settings** is "Do not allow user consent" (or only allows verified publishers), or
- the browser shows "Need admin approval" during `npm run login`.

In that case an admin clicks **Grant admin consent for <tenant>** on the app's API permissions page.

## 2. Configuration and login

| Variable | Required | Default |
|---|---|---|
| `MSTODO_CLIENT_ID` | yes | – |
| `MSTODO_TENANT_ID` | no | `organizations` |

```sh
npm install
npm run build
MSTODO_CLIENT_ID=<client-id> MSTODO_TENANT_ID=<tenant-id> npm run login
```

In fish: `env MSTODO_CLIENT_ID=<client-id> MSTODO_TENANT_ID=<tenant-id> npm run login`.

`npm run login` runs the built `dist/login.js`, so run `npm run build` first. It prints a code and a URL to stderr. Open the URL, enter the code and sign in.

The MSAL token cache is stored in `~/.config/mcp-ms-todo/token-cache.json` (file mode 0600, directory mode 0700). The server refreshes tokens silently from that cache. It never starts a login on its own: if the cache is empty or the refresh token expired, tools return `Not authenticated – run \`npm run login\` in <path>`.

## 3. Register in Claude Code (user scope)

```sh
claude mcp add ms-todo --scope user \
  -e MSTODO_CLIENT_ID=<client-id> -e MSTODO_TENANT_ID=<tenant-id> \
  -- node /abs/path/to/todo-mcp/dist/index.js
```

## 4. Verify

Inside Claude Code, run `/mcp`. `ms-todo` should be listed as connected with 9 tools. Then ask, e.g., "list my To Do lists".

## Hosted server

The Go server runs at `https://mcp.todo.p4e.io/mcp`; each user signs in with their own Microsoft account.

```sh
claude mcp add --transport http ms-todo-http https://mcp.todo.p4e.io/mcp --scope user
```

It has the 9 tools above plus `todo_delete_list`, which deletes a list and all its tasks (exact name only; built-in lists are refused). The tool is marked destructive, and Claude Code asks before each call unless you allow it. To turn it off for yourself:

- **Claude Code:** add it to `permissions.deny` in `~/.claude/settings.json`:
  ```json
  { "permissions": { "deny": ["mcp__ms-todo-http__todo_delete_list"] } }
  ```
- **claude.ai:** Settings → Connectors → the connector → switch the tool off.

Claude Team/Enterprise admins can optionally connect it for the whole org without member sign-in; it is off by default. See [docs/claude-org-connect.md](docs/claude-org-connect.md) for the risks and setup.

## Development

- `npm run build` compiles `src/` to `dist/`.
- `npm test` runs vitest. Graph is mocked.
- stdout is reserved for MCP messages; all logging goes to stderr.
