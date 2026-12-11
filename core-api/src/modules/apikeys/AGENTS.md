# apikeys module

Stores API keys in the `api_keys` table. Today it is used only for workspace keys, which authenticate the MCP endpoint.

## Layout

- `apikeys.module.ts`: exports `ApiKeysService`; imported by `WorkspacesModule` and `McpServerModule` (`McpGuard`).
- `apikeys.service.ts`: `create`, `findByKey`, `getCurrentApiKey`, `findOne`, `update`, `remove`, `revoke`. `apiKeysRepository` is public.
- `apikeys.controller.ts`: `@Controller('api-keys')` with no routes.
- `entities/apikey.entity.ts`: `ApiKey`.

## Public surface

- No HTTP routes. Workspace keys are read and rotated through `GET /workspaces/api-key` and `POST /workspaces/:id/api-key/rotate` (workspaces module).
- `McpGuard` (`src/mcp/mcp.guard.ts`) calls `findByKey` with the `x-oasm-api-key` header. It accepts only `type = WORKSPACE`, and sets `request.workspaceId = ref`.

## Data model

- `api_keys`: `key` holds the key encrypted with the KEK (`encrypt`), so the workspace page can show it again; rows from before encryption are encrypted on their next `getCurrentApiKey` read. `keyHash` (SHA-256 hex, unique) is what `findByKey` matches. `create` returns the plain key once, on the returned entity only. `EncryptionUpgradeService` re-encrypts `key` on KEK rotation. `type` is a varchar typed as `ApiKeyType` (`workspace`, `mcp`). `ref` is the owning id (the workspace id for `WORKSPACE`). Revocation uses `isRevoked` / `revokedAt`.
- `workspaces.apiKeyId` and `tools.apiKeyId` are one-to-one FKs into this table.

## Invariants

- `create` revokes every active key with the same `(type, ref)` before it saves the new one. "Create" therefore means "rotate", and there is at most one active key per `(type, ref)`. The two steps are not in a transaction.
- `getCurrentApiKey` **throws** a plain `Error` when no key exists, despite its `| null` return type. `WorkspacesService.getWorkspaceApiKey` catches that and rotates, so the first read creates a key.
- `findByKey` throws a generic `NotFoundError` that never contains the key. Audit and event actor names use `apiKeyLabel` (last four characters), never the key.

## Coupling

- Imported explicitly by `WorkspacesModule`. Global for everyone else.
- `tools/tool-sync.service.ts` runs raw SQL on `api_keys` with `type = 'tool'`, a value that is not in `ApiKeyType`.

## Testing

`apikeys.service.spec.ts`: encryption, hashing, legacy upgrade.
