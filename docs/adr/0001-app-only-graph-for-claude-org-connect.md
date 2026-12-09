# 1. App-only Graph access for Claude's org-wide automatic connection

- Status: accepted
- Date: 2026-12-09

## Context

Claude Team/Enterprise admins can connect a connector once for all members (Enterprise Managed Auth). Claude then sends a signed identity assertion (ID-JAG) that names the member's email, instead of a sign-in at our identity provider. The server is an Entra OAuth proxy: every Graph call uses an on-behalf-of exchange of the user's Entra token. An assertion carries no Entra token, so on-behalf-of is impossible.

## Decision

Behind a flag that is off by default (`EMA_ENABLED`), accept Claude-issued assertions on the token endpoint.
- **Mapping:** map the asserted email to exactly one enabled Entra member in an allowed domain and security group.
- **Token:** issue a one-hour sealed token that holds only that user's object id.
- **Graph access:** serve tools with an app-only Graph token of a **separate** app registration (`Tasks.ReadWrite.All`, `User.Read.All`, `GroupMember.Read.All`), always addressing `/users/{object id}`.
- **Replay:** the `jti` check is in memory, so the chart requires one replica while the flag is on.

Details, risks and setup: [docs/claude-org-connect.md](../claude-org-connect.md).

## Consequences

- One flag gives members connection without sign-in. In exchange, the server becomes the only guard between a user and every other user's tasks, and Entra MFA and Conditional Access no longer apply on this path.
- The separate app keeps the normal app's secret per-user. The EMA app's secret is tenant-wide and must be treated as such.
- One replica while enabled: there is no redundancy during node drains.
- Some To Do operations may not support app-only access (Microsoft documents delete-list as unsupported); they fail as tool errors.

## Alternatives considered

- **Per-member interactive sign-in only** (status quo): no new risk, but no automatic connection.
- **Application permission on the existing app:** fewer registrations, but its secret would become tenant-wide even with the flag off.
- **Shared replay store (keydb):** allows several replicas, but adds a dependency for a feature that is off by default. Revisit if EMA is used widely.
