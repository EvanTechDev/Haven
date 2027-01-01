# 012 — Add multi-tenant admin CLI commands wrapping the `/admin` API

**Executor instructions:** Self-contained feature plan. Verify live admin API routes/payloads and CLI structure match Current state; STOP if changed. Only edit files in Scope. Preserve invite-only auth of create/migrate, never print tokens/secrets into logs/files unexpectedly, require explicit confirmation for destructive actions.

**Drift check:** No `.git` metadata available; compare `packages/pds/src/tenant-admin.ts` routes/isAdmin, `packages/pds/src/cli/index.ts`/`cli/utils/pds-client.ts`/existing commands, `operator guide`, and `plans/in-progress/multi-tenant-pds.md` milestone 5 with Current state.

## Status

- Priority: P2
- Effort: M
- Risk: MED (admin credentials/destructive operations/one-time secrets)
- Depends on: 010 recommended (share API contract/docs), 001
- Category: Direction — operations / DX
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

The tenant admin API exists (`/admin/invites`, `/admin/accounts`, create/verify/migrate/reset-password/reset-totp/takedown/delete/firehose-reset/KEM/PLC endpoint), but every workflow in the multi-tenant operations guide is raw `curl` with manual JSON parsing and copying one-time secrets (`invite`, `recoveryKey`, `authToken`). Plan milestone 5 (`plans/in-progress/multi-tenant-pds.md:51-53`) explicitly calls for admin invite/account commands and remains unimplemented; `packages/pds/src/cli/index.ts:27-42` has no `admin` command group. Operators risk shell quoting mistakes, leaking secrets in shell history, and destructive mistakes.

## Current state

- CLI entry `packages/pds/src/cli/index.ts` registers commands: init, secret, passkey, app-password, migrate, migrate-token, identity, rotation-keys, activate, deactivate, status, emit-identity, dashboard, spaces (citty `subCommands` map). Shared HTTP client `packages/pds/src/cli/utils/pds-client.ts` handles XRPC calls/auth headers; inspect existing command files for flags/token/config conventions (e.g. `cli/commands/passkey.ts`, `app-password.ts`, `secret.ts`).
- `tenant-admin.ts` routes under `/admin/*` (mounted when `MULTI_TENANT=true`), all check `isAdmin` (timing-safe Bearer `env.ADMIN_TOKEN`) **except** `/admin/accounts/create` and `/admin/accounts/migrate` which are intentionally invite-token-authorized (no admin token). Admin payloads/responses:
  - POST `/admin/invites` `{did?, expiresInDays?}` → `{invite, expiresAt}`
  - GET `/admin/accounts` → `{accounts}` (fields from directory.listAccounts; inspect shape)
  - GET `/admin/accounts/kem?did=` → KEM info
  - POST `/admin/accounts/publish-kem` `{did, current?}` → publish result
  - POST `/admin/accounts/update-plc-endpoint` `{did, endpoint}` → result
  - POST `/admin/accounts/delete` `{did}` → `{deleted, blobsDeleted}`
  - POST `/admin/accounts/reset-password` `{did, password}` → `{did, reset: true}`
  - POST `/admin/accounts/reset-totp` `{did}` → `{did, totpReset: true}`
  - POST `/admin/accounts/takedown` `{did, status: "takendown"|"suspended"|null}` → `{did, status, active}`
  - POST `/admin/firehose/reset` → `{closed}`
  - POST `/admin/accounts/create` invite-only `{invite, handle, password}` → `{did, handle, recoveryKey, message}`
  - POST `/admin/accounts/create-did-web` admin `{invite, handle, password}` → `{did, handle, message}`
  - POST `/admin/accounts/migrate` invite-only `{invite, did, handle, password}` → `{did, handle, authToken, pdsHostname, message}`
  - POST `/admin/accounts/verify-handle` `{did}` → verify/enable result or error
- Admin token env validation >=32 chars; base URL type likely hostname/config from existing CLI (inspect). `ADMIN_TOKEN` is a worker env secret, not usually in `.dev.vars` on operator's machine; CLI should accept `--admin-token`/`ADMIN_TOKEN` env and/or `--pds` URL; never store in repo files. One-time secrets should print to stdout/TTY or optionally require explicit flag to write protected file? Default print once with warning; no automatic shell history leak beyond user terminal (document).
- `docs/src/content/docs/operate/multi-tenant.md` (Chinese, plan 007 translates/updates) documents raw curl admin workflows; plan 007 should reference new CLI once available (coordinate; this plan may update its admin section if 007 not merged, otherwise note docs update).
- Existing CLI tests under `packages/pds/test/cli*` use `vitest.config.cli.ts`; inspect patterns for mocking HTTP/CLI commands.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build PDS | `bun run --filter @getcirrus/pds build` |
| CLI tests | `bun run --filter @getcirrus/pds test:cli` |
| Unit tests | `bun run --filter @getcirrus/pds test:unit` |

## Scope

In scope:
- New CLI admin command group under `packages/pds/src/cli/commands/admin.ts` (or similar) + registration in `cli/index.ts` + small HTTP helper/client methods (`pds-client.ts` or new admin-client helper)
- Documentation: update CLI reference (`packages/pds/README.md` coordinate 007) and multi-tenant guide (coordinate 007; add CLI examples/prefer CLI over curl); maybe `docs/.../operate/admin-dashboard.md` from 010 mentions CLI if both land
- Tests under `packages/pds/test/` (CLI + any client helper tests)
- No server-side API changes required unless missing idempotency/response fields block CLI; prefer using existing endpoints as-is

Out of scope:
- Changing admin API auth or adding public signup
- Interactive web console (plan 010)
- Adding admin token to worker env automatically
- Commands for single-user account management that already exist (passkey/app-password/migrate/etc.); this group targets multi-tenant `/admin/*`
- Backup/restore (plan 013)

## Git workflow

If git exists, branch `advisor/012-multitenant-admin-cli`; commit per command group; do not push/PR. No `.git` here.

## Steps

### 1. Design CLI auth/connection options and command tree

Inspect existing CLI flag conventions (e.g. `--pds`, `--token`, env vars) in `cli/index.ts`, `cli/utils/*`, and commands. Define consistent options for admin commands:
- PDS origin/URL (e.g. `--url https://...` or existing `--pds` convention; verify how other CLI commands determine base URL; reuse utility).
- Admin token: `--admin-token` (or existing token flag) and/or env `CIRRUS_ADMIN_TOKEN`/`ADMIN_TOKEN`; never echo it. For invite-only create/migrate, admin token optional/not required; still allow connection URL.
- Output: human-readable tables/text default; `--json` for scripting perhaps; never dump admin token/password. One-time secrets clearly labeled "shown once" and printed in full (required to use); maybe support `--out <file>` with 0600? Keep simple: stdout/TTY only + warning, optionally `--quiet`? Avoid writing secrets to cwd files automatically.
- Confirmation: destructive `delete`, `takedown` (maybe only for set status; restoring less risky), `firehose reset`, `spaces reset` (if included) require interactive confirm typing DID/target or `--yes` flag explicitly documented. Non-TTY without `--yes` should fail for destructive commands.
- Password input: `reset-password` / account create forms should prompt hidden input or accept `--password-stdin` (avoid `--password` flag visible in process list/shell history? Existing app-password commands may use prompts; inspect and match. Implement hidden prompt using existing prompt library or read stdin; support generated password output with warning or `--password` for automation with documentation caution. At minimum warn if password passed via argv; never log it.)
- Command tree:
  ```
  pds admin invite [--did <did>] [--expires-in-days 7]
  pds admin accounts list [--json]
  pds admin accounts verify-handle <did>
  pds admin accounts create [--invite <token>] --handle <handle> [password prompt]
  pds admin accounts create-did-web --invite <token> --handle <handle> [password]
  pds admin accounts migrate --invite <token> --did <did:plc> --handle <handle> [password]
  pds admin accounts reset-password <did> [password prompt/generate]
  pds admin accounts reset-totp <did>
  pds admin accounts takedown <did> --status takendown|suspended|restore
  pds admin accounts delete <did> [--yes]
  pds admin accounts kem <did> | publish-kem <did> | update-plc-endpoint <did> --endpoint <url>
  pds admin firehose reset [--yes]
  pds admin spaces status --did <did> | reset --did <did> [--yes]   (optional; uses XRPC admin endpoints with ADMIN_TOKEN, see below)
  ```
  Use citty subcommands; adapt naming to CLI style. For create/migrate, call `/admin/accounts/create` or `/admin/accounts/migrate` **without** requiring admin token (and maybe without sending admin token? Server ignores auth on those routes; send no credential or invite only; do not mislead users into thinking admin token required—help text should say invite token authorizes). `create-did-web` requires admin token.
- `accounts list` should display DID, handle, enabled/disabled, email if returned; inspect `listAccounts()` fields and handle optional fields gracefully. Maybe add client-side filter flags optional.
- One-time output: invite command prints `invite` + expiry; create prints `recoveryKey` + did/handle + message; migrate prints `authToken` + pdsHostname + message. Add warnings not to share/log and store securely.
- For `validate` errors: surface server `{error,message}` with non-zero exit; handle 401 admin token invalid clearly.

**Verify:** `bun run --filter @getcirrus/pds build` and `bunx pds admin --help` (via built CLI entry) shows commands/help. In tests, invoke command handlers with mocked fetch or run CLI against test server.

### 2. Implement admin HTTP client helper

Add a small client module (e.g. `cli/utils/admin-client.ts`) with methods for each `/admin/*` route using base URL + admin token; JSON request/response; error parsing; timeout via AbortSignal; never logs auth header/body passwords/secrets. For invite-only endpoints, allow calling without admin token. Ensure endpoints paths correct and encode `?did=` for KEM/spaces. Reuse existing CLI fetch helper if present to match conventions.

### 3. Optional `admin spaces` commands

If Spaces admin endpoints are part of operator flow, add `pds admin spaces status|reset --did <did>` calling `/xrpc/gg.mk.experimental.getSpacesStatus?did=...` and `spacesReset?did=...` with `Authorization: Bearer ADMIN_TOKEN`. Treat as optional but useful; reset requires confirmation. Tests can mock; if plan 010 dashboard exposes this, CLI parity nice. Do not add if it expands scope too much—at least document curl/dashboard; marking optional is fine, but user asked all direction suggestions, include it.

### 4. Docs

Update `packages/pds/README.md` CLI reference with `admin` subcommands (coordinate plan 007's rewrite; if 007 not merged, add section near CLI reference). Update multi-tenant operations guide admin workflows to prefer CLI commands with examples, keeping curl API reference for advanced/automation (and preserve invite-only auth explanation for create/migrate). If plan 007 is translating guide, coordinate wording; this plan may add an English CLI section/file to avoid stepping on translation, and note linking. Add warning about `ADMIN_TOKEN` handling and one-time secrets. Ensure `pds admin --help` examples accurate.

### 5. Tests

Follow `packages/pds/test/cli*` conventions (inspect existing CLI test helpers/mock server; likely spawn CLI or call command handler with mock fetch). Add:
1. Command registration/help contains admin subcommands (CLI test import entry/run with `--help`).
2. `admin invite` calls `POST /admin/invites` with Bearer token and correct JSON body/expiry, prints invite/expiresAt; missing token gives clear error (server 401 mocked/real).
3. `admin accounts list` calls `GET /admin/accounts` and renders rows; `--json` output parseable.
4. `admin accounts create` and `migrate` call invite-only endpoints **without** requiring admin token and print recoveryKey/authToken once; verify request payload fields; `create-did-web` uses admin token.
5. `reset-password` prompts/reads password and sends body (validate client password rules >=12 chars <=72 bytes), does not write password to stdout/logs; `reset-totp`, `verify-handle`, `takedown` payload/status mapping (`restore` → status null), `delete` requires confirmation/`--yes` and sends DID; `firehose reset` confirmation guard.
6. Error handling: server error JSON → non-zero exit and message, no secret echo; network failure clear; one-time secret output only on success.
7. If spaces commands added: correct paths/query/auth/confirmation; reset guard.
Use mock fetch/HTTP server rather than real Worker if CLI tests mock network; if CLI tests can run against miniflare worker fixture, reuse helpers to test end-to-end admin auth? At minimum unit-test client calls + CLI output. Ensure no test asserts secrets in logs accidentally.

### 6. Final checks

Build CLI/PDS, run CLI tests/unit tests/typecheck/lint/format; docs build if docs touched.

## Test plan

CLI-focused tests as above with mocked HTTP; verify payload contracts against `tenant-admin.ts` source (or run integration against module if feasible). Test destructive confirmation and invite-only auth behavior explicitly. Check secret values aren't printed in help/errors; one-time outputs expected only in success output.

## Done criteria

- [ ] `pds admin` command group implements invite, accounts list/create/create-did-web/migrate/verify-handle/reset-password/reset-totp/takedown/delete/KEM/publish-kem/update-plc-endpoint, firehose reset, and (optional or included) spaces status/reset.
- [ ] Admin token passed via accepted flag/env, never logged; admin routes use Bearer; create/migrate work with invite token only without requiring admin token; 401 errors clear.
- [ ] One-time secrets (invite/recoveryKey/authToken) printed once with warnings; passwords prompted/stdin without leaking in argv/default logs; destructive commands require confirmation or explicit `--yes`.
- [ ] Docs/CLI reference and multi-tenant guide updated with commands/examples and security notes.
- [ ] CLI tests cover registration/help, payloads, auth headers, invite-only create/migrate, secret output, errors, destructive confirmations.
- [ ] Build/CLI tests/unit tests/typecheck/lint/format pass.

## STOP conditions

- Admin API contracts differ from Current state or there are missing endpoints needed for core commands; report differences before implementing server changes (server changes out of scope unless tiny and justified).
- CLI framework/auth conventions cannot support subcommand groups/flags without large refactor; report approach.
- Test harness cannot run CLI commands with mocked HTTP in reasonable effort; implement client helper unit tests + command handler tests and report gaps.
- Docs conflict with plan 007 translation in a way that would create duplicate/contradictory guides; coordinate by updating only a clearly scoped section or report.

## Maintenance notes

- Keep CLI commands/wrappers in sync with `/admin/*` routes in `tenant-admin.ts`; when adding routes add CLI + dashboard (010) + docs + tests. Consider generating/admin API OpenAPI-like types later if drift grows.
- Never add admin token defaults to project files or persist tokens; if config file support is added, document secure file permissions and avoid checking into git.
- Destructive commands should remain guarded; automation should use explicit `--yes` intentionally.
