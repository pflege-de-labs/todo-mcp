# todo-mcp

Deploys the todo-mcp server (Microsoft To Do over MCP, Entra ID OAuth): a Deployment, a Service (`http` 80, `metrics` 9090), an optional ServiceMonitor, and a PodDisruptionBudget when `replicaCount > 1`.

## Required values

- `config.baseURL`, `config.tenantID`, `config.clientID`
- `existingSecret`: Secret with keys `CLIENT_SECRET` and `STATE_KEY` (32 bytes, std base64)

`config.allowedRedirectURIs` is optional; empty keeps the server default allowlist.

## Claude org-wide automatic connection (optional)

`ema.enabled` (default `false`) lets Claude connect all org members without a Microsoft sign-in, using app-only Graph access. It needs `ema.trustedIssuers`, `ema.emailDomains`, `ema.groupID` and `ema.clientID`, the Secret key `EMA_CLIENT_SECRET`, and `replicaCount: 1`. Read [docs/claude-org-connect.md](../../docs/claude-org-connect.md) for risks and Entra setup first.

## Example

```yaml
config:
  baseURL: https://todo-mcp.example.com
  tenantID: 00000000-0000-0000-0000-000000000000
  clientID: 11111111-1111-1111-1111-111111111111
  allowedRedirectURIs:
    - https://claude.ai/api/mcp/auth_callback
existingSecret: todo-mcp
metrics:
  serviceMonitor:
    enabled: true
```
