---
title: Admin dashboard
description: Use the built-in /admin web console to inspect status and manage a multi-tenant PDS.
---

Cirrus serves a built-in operator console at `/admin` from the same Worker as your PDS. No separate deployment is required.

## Access and security model

- The shell page and its `/admin/assets/*` assets are public static files but contain no secrets.
- In **single-user** mode the console is read-only: it shows health, version, Spaces configuration and binding presence. Account management stays in the `pds` CLI.
- In **multi-tenant** mode (`MULTI_TENANT="true"`) the console unlocks with `ADMIN_TOKEN`. The token is stored only in the current tab's `sessionStorage`, sent as `Authorization: Bearer <token>`, and cleared by **Lock**. No cookies are used, so cross-site form posts cannot authenticate.
- The page is served with a strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- One-time values (`invite`, `recoveryKey`, migration `authToken`) are shown only in an in-memory dialog. They are never written to storage or logs and cannot be retrieved again.

## What you can do

- **Status overview:** mode, health, version, account and enabled-account counts, Spaces configuration and bindings.
- **Accounts:** filter by DID/handle/email; verify a handle's DNS TXT record; reset password; reset TOTP; takedown/suspend/restore; inspect/publish KEM (`atproto_kem`); update the PLC PDS endpoint; permanently delete an account after typing its DID.
- **Invites and onboarding:** create invite tokens; create inactive accounts; create did:web accounts; migrate existing accounts with invite tokens.
- **Operations:** reset the firehose; inspect per-tenant Spaces status; reset Spaces data (typed DID/RESET confirmation).
- **CLI equivalent:** `pds admin ...`, `pds totp ...`, `pds backup` / `pds restore`.

## Audit logging

Mutating `/admin/*` requests emit a JSON line to Worker logs:

```json
{
	"type": "audit",
	"scope": "admin",
	"method": "POST",
	"path": "/admin/accounts/delete",
	"status": 200,
	"durationMs": 42
}
```

Bodies, tokens and one-time secrets are never logged. Configure Workers Logs retention or a Logpush/observability sink if you need long-term audit retention.

## Related pages

- [Multi-tenant hosting](/operate/multi-tenant/)
- [Monitor your PDS](/operate/monitor/)
- [pds CLI](/reference/pds-cli/)
