---
title: Multi-tenant hosting (experimental)
description: Run invite-managed tenant accounts on one Cirrus PDS.
---

Cirrus can host multiple invite-managed accounts on one Worker when `MULTI_TENANT="true"`. This mode is experimental: each tenant gets its own DID, repo, blobs, secrets and optional Spaces, while the directory Durable Object manages invites, token routing and aggregated firehose state.

## What is supported

- Invite-managed accounts with a directory invite directory (`/admin/invites`).
- `did:plc` accounts created through PLC genesis, and `did:web` tenants for domains routed to the Worker.
- DNS TXT handle verification (`_atproto.<handle>`) before activation for both admin-created and standard `createAccount` accounts.
- Per-tenant sealed credentials (AES-GCM with DID as AAD), per-tenant token index, blob namespace separation, full account deletion, and per-tenant Spaces when `SPACES_ENABLED="true"`.
- Aggregated multi-tenant firehose (`subscribeRepos` via the directory DO).
- TOTP + backup codes and scoped app passwords per tenant.
- Admin dashboard at `/admin` and the `pds admin ...` CLI.

## Configuration

Start from the standard template `wrangler.jsonc` (four Durable Object bindings and `v1`–`v3` migrations) and set:

```jsonc
"vars": {
	"MULTI_TENANT": "true",
	"PDS_HOSTNAME": "pds.example.com",
	// Optional: comma-separated tenant handle domains
	"HANDLE_DOMAINS": "example.com,another.example"
}
```

Required secrets: `ADMIN_TOKEN` (at least 32 characters) and `ACCOUNT_ENCRYPTION_KEY` (at least 32 characters). Existing deployers upgrading from older releases must add the `TENANTS`/`SPACES`/`SPACES_INDEX` bindings, matching Worker exports (`TenantDirectoryDurableObject`, `SpaceDurableObject`, `SpaceIndexDurableObject`) and `v2`/`v3` migrations. Run `bunx upgrade-pds@latest` if you use the upgrade CLI.

## Operating accounts

Open `https://<PDS_HOSTNAME>/admin` in a browser and unlock with `ADMIN_TOKEN`, or use the CLI:

```bash
export ADMIN_TOKEN="..."
bunx pds admin invite --days 7
bunx pds admin create --invite <token> --handle alice.example.com
bunx pds admin verify-handle --did did:plc:...
bunx pds admin accounts
bunx pds admin takedown --did did:plc:... --status takendown
bunx pds admin reset-totp --did did:plc:...
```

`pds admin create` and `pds admin migrate` are authorized by the invite token itself, not the admin token. Every other admin endpoint requires `Authorization: Bearer <ADMIN_TOKEN>`. Standard clients can also call `com.atproto.server.createAccount` with an invite; the account stays inactive until the handle DNS TXT record verifies before a session is issued.

Invite tokens, recovery keys and migration `authToken` values are displayed once and are never stored by the dashboard/CLI.

## Security notes

- Never expose `ADMIN_TOKEN` in browser storage other than the operator tab's `sessionStorage`; the dashboard sends it only as a Bearer header and never uses cookies.
- Admin mutations emit structured `type: "audit"` JSON log lines (path, method, status, duration — never bodies or secrets). Forward Worker logs to your observability sink if you need retention.
- Rate limits are per-isolate fixed windows; for hostile internet traffic also enable Cloudflare WAF/Rate Limiting rules at the edge.
- Spaces are beta and encrypt records, writer state and blobs at rest with per-space AES-256-GCM keys derived from each tenant's sealed KEM key; metadata, policy JSON and notification queues remain plaintext, legacy plaintext records are migrated only on rewrite, and multiple accounts per space are not supported. Back up each tenant's KEM key — losing it makes encrypted space data unrecoverable.

## Limits

Public self-signup is intentionally disabled: accounts require an invite issued by the operator. Handles on domains outside the PDS wildcard/handle domains require DNS TXT proof of control. Multi-tenant backup currently covers one account at a time via `pds backup`/`pds restore`; it does not export directory invites, token indexes or all-tenant state in one operation.
