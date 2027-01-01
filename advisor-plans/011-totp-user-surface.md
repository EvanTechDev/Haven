# 011 — Add user-facing TOTP enrollment, recovery, and documentation

**Executor instructions:** Self-contained feature plan. Verify live TOTP backend/routes/CLI match Current state; STOP if changed. Only edit files in Scope. Never log or store plaintext TOTP secrets/backup codes beyond the one-time setup response; preserve existing lockout/replay protections.

**Drift check:** No `.git` metadata available; compare `xrpc/server.ts` TOTP handlers, `account/store.ts`/`totp.ts`, `oauth.ts` verifyUser, `cli/index.ts`, `tenant-admin.ts` reset-totp route, and existing details in Current state.

## Status

- Priority: P2
- Effort: M
- Risk: MED (2FA enrollment/recovery is security-sensitive)
- Depends on: 010 (recommended: enrollment/recovery UI can live in admin dashboard/existing passkey page patterns), 001
- Category: Direction — security feature / UX
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

TOTP 2FA + backup codes + lockout + operator reset are implemented in the backend and OAuth login verification, but there is no user-facing way to discover or use them:
- CLI (`packages/pds/src/cli/index.ts:27-42`) has no `totp` command.
- No docs anywhere under `docs/src/content` or package/template READMEs mention TOTP/2FA.
- No web surface for enrollment/recovery; users must hand-call non-standard XRPC methods (`setupTotp`/`enableTotp`/`disableTotp`/`getTotpStatus`).
- Single-user lost-authenticator recovery depends on operator reset endpoint (`/admin/accounts/reset-totp` only exists in multi-tenant directory admin app), so a single-user operator without admin API/CLI needs manual recovery path/documentation.

## Current state

Backend routes in `packages/pds/src/index.ts:1134-1146`: POST `setupTotp`, `enableTotp`, `disableTotp`, GET `getTotpStatus`, all `requireAuth`, handlers in `xrpc/server.ts` call `requireFullSession` (static/session only; app passwords/OAuth cannot manage). Handlers:
- `setupTotp`: refuses if enabled; generates secret, seals with `totpSealKey(c)` + AAD `${DID}:totp`, stores pending secret with 10-min expiry, returns `{secret, otpauthUri}`.
- `enableTotp`: verifies code from pending secret, generates 10 backup codes, stores SHA-256 hashes, consumes proof step, returns `{enabled:true, backupCodes}` once.
- `disableTotp`: requires current password + valid factor when enabled, clears TOTP.
- `getTotpStatus`: returns `{enabled, backupCodesRemaining}`.
`oauth.ts` `verifyUser` calls bcrypt compare then TOTP verification; login requires auth factor when TOTP enabled; backup codes/lockout (5 failures → 5 min lock) in `totp.ts`/`account/store.ts`. Admin reset route in `tenant-admin.ts` `/admin/accounts/reset-totp` (admin token) clears TOTP. Tests: `packages/pds/test/totp-scoped-app-password.test.ts`, `app-passwords`, etc.
CLI client (`packages/pds/src/cli/utils/pds-client.ts`) has XRPC call helpers; CLI commands in `packages/pds/src/cli/index.ts` include init, secret, passkey, app-password, migrate, migrate-token, identity, rotation-keys, activate, deactivate, status, emit-identity, dashboard, spaces. Passkey CLI commands show the bearer/session auth pattern (inspect `cli/commands/passkey.ts` or similar for login token handling; TOTP commands need a full session token, not app password, with password login possibly requiring existing TOTP code if 2FA already enabled—inspect CLI auth flow).

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build PDS | `bun run --filter @getcirrus/pds build` |
| Unit tests | `bun run --filter @getcirrus/pds test:unit` |
| CLI tests | `bun run --filter @getcirrus/pds test:cli` |
| All tests | `bun run test` |

## Scope

In scope:
- `packages/pds/src/cli/` new `totp` command(s) and client calls
- `packages/pds/src/admin-dashboard.ts` (if 010 landed, add a "My security/2FA" panel for logged-in account? Admin dashboard is admin-token based, not user password session—**do not** mix user TOTP enrollment into admin console authentication unless clearly separate. Better user-facing surface: either extend single-user `/status` page or add passkey-style personal security page `/settings/security` authenticated via password session/login form, or document CLI/dashboard enrollment via separate account login. Since passkey management CLI exists and passkey registration page public token flow exists, simplest v1 is CLI + docs + optional authenticated settings page using session JWT from login; do not store passwords/long-lived tokens in browser localStorage; if building page, reuse existing server-rendered HTML/JS with password login form or session token entry.
- Docs: new guide `docs/src/content/docs/guides/two-factor-authentication.md` (or operate/security page; check sidebar conventions) + sidebar entry; mention in README/template README/CLI reference.
- Tests for CLI command flows and any UI route.
- Admin/operator recovery docs: reset TOTP via admin dashboard/CLI/admin API; single-user recovery procedure (document static/session login bypass? Inspect existing single-user recovery options—CLI may use AUTH_TOKEN? `requireFullSession` accepts static AUTH_TOKEN; CLI can call disableTotp? disableTotp requires full session (static token qualifies!) + password + current TOTP if enabled. Static token is full session but handler still requires password+TOTP to disable; so single-user lost authenticator cannot disable via disableTotp unless TOTP reset from account store/admin route absent. Check if `pds` CLI can reset via direct DO? CLI talks HTTP only; could add admin reset route for single-user guarded by AUTH_TOKEN? That is a security decision. Plan should specify: add a single-user operator recovery command likely using static AUTH_TOKEN + password? Need safer: add an authenticated-with-AUTH_TOKEN/password recovery endpoint or CLI working via admin-only local? Inspect `tenant-admin` mounting in single-user: admin app not mounted. Could mount `/admin/accounts/reset-totp` in single-user with `AUTH_TOKEN` auth? Or add CLI command using existing static token + password confirmation to clear TOTP (server endpoint guarded by requireFullSession static/session + password revert? For single-user, static AUTH_TOKEN is operator full trust, so an operator-only reset method similar to admin reset-totp using static AUTH_TOKEN can clear; document that anyone with AUTH_TOKEN is operator and already has full account power. Implement e.g. extend `disableTotp`? No—keep user disable requiring current factor; add non-standard `resetTotp` endpoint requiring static AUTH_TOKEN (method static) + password? Or mount admin reset with admin auth in single-user using AUTH_TOKEN; document recovery via CLI `pds totp reset --token <AUTH_TOKEN>`). Decide in plan step based on existing auth model; prefer minimal: add `pds totp reset` that calls a server endpoint guarded by `requireAuth` + `requireFullSession` + explicit current AUTH_TOKEN? requireFullSession accepts static AUTH_TOKEN which CLI can use, and require password confirmation to prevent accidental; no TOTP requirement for recovery. Security rationale: static AUTH_TOKEN already grants full trust including account data; password confirmation adds protection. For multi-tenant, operator uses admin reset (ADMIN_TOKEN), not tenant AUTH_TOKEN; document both.

Out of scope:
- WebAuthn/passkey changes
- Changing TOTP algorithm/lockout policy
- Email 2FA
- Storing plaintext backup codes/secrets server-side

## Git workflow

If git exists, branch `advisor/011-totp-user-surface`; do not push/PR. No `.git` here.

## Steps

### 1. Add CLI `pds totp` commands

Inspect existing CLI structure/auth utilities (`cli/utils/pds-client.ts`, auth/login helpers, command registration). Add subcommands:
- `pds totp setup` — authenticate with password session (prompt password and existing TOTP code if needed via CLI client login helper; handle `AuthFactorTokenRequired` by prompting code/backup code), call `POST /xrpc/com.atproto.server.setupTotp`, print secret + otpauth URI (warn sensitive; maybe offer terminal display only; do not log to files).
- `pds totp enable --code <6-digit>` — call `enableTotp`; print backup codes **once** clearly (warn store offline, each single-use).
- `pds totp status` — call `getTotpStatus`; print enabled/backup codes remaining.
- `pds totp disable` — prompt password + current TOTP/backup code, call `disableTotp`.
- `pds totp reset` (operator recovery) — for single-user with static/auth session + password/new endpoint described below or existing admin API? For multi-tenant admin use plan 012 `pds admin ... reset-totp`; CLI `totp reset` can target multi-tenant admin API if ADMIN_TOKEN provided or single-user recovery endpoint. Keep clear separation in help text.
Follow existing CLI conventions (citty, flags/env for PDS URL/token, interactive prompts via existing helper, non-zero exit on errors). Do not echo password/token in logs. Add retry/clear error for missing factor code.

### 2. Add safe single-user operator recovery path

Inspect `requireFullSession` (static AUTH_TOKEN qualifies) and how single-user account DO is accessible via HTTP. Add server route (likely non-standard XRPC or `/admin/...` available in single-user) e.g. `POST /xrpc/gg.mk.experimental.resetTotp` guarded by `requireAuth` + `requireFullSession` (accepts static AUTH_TOKEN/session; maybe explicitly require `method === "static"` to prevent stolen password session clearing 2FA? A stolen password session without factor is exactly what 2FA protects against; if session JWT can be obtained only after TOTP login, then session already passed TOTP—clearing TOTP with a session requires password confirmation; static operator token is operator-level. Safer: require password confirmation AND (method === "static" OR session was not app-password); a live password session exists only after TOTP if enabled, so it's safe; document). Body `{password}` verify bcrypt; call `accountDO.account().clearTotp()`; return `{totpReset:true}`. In multi-tenant mode, admin reset endpoint exists for operators; tenants with lost factor use admin reset; don't expose this endpoint to tenant users unless operator token/password session—requireFullSession session for tenant could let logged-in user clear 2FA with password only, bypassing 2FA on that session (they already logged in with 2FA, so okay, but a stolen long-lived session could clear 2FA; require password + maybe existing TOTP? recovery conflict). Restrict endpoint to `method === "static"` or admin token/multi-tenant admin path to avoid weakening 2FA; single-user recovery intended for operator with AUTH_TOKEN + password. Implement accordingly and document. Add tests.

If product prefers not adding endpoint, document direct DO/D1 CLI admin procedure; but CLI is HTTP-only, so endpoint is cleanest.

### 3. Optional personal security web page (only if 010/pattern available)

If reasonable, add a minimal `/security` or `/account/security` page reusing server-rendered HTML/JS patterns (no framework, strict CSP) where a user can log in with password (+TOTP) via existing `/xrpc/com.atproto.server.createSession`, hold session token in memory/sessionStorage, call TOTP setup/enable/disable/status, display otpauth URI (maybe render QR as ASCII/instructions rather than external QR service; offline only; avoid external images under CSP), and show backup codes once. If this scope is too large or duplicates passkey UI, implement CLI + docs and clearly mark web UI as follow-up in docs; user asked direction suggestions "尽量全写" so plan can include as optional Step 3 with explicit decision point. Never store password/TOTP secret/backup codes in localStorage; session token sessionStorage only, no cookies; CSP strict; CSRF via Authorization header.

### 4. Docs + recovery guidance

Add `docs/src/content/docs/guides/two-factor-authentication.md` (or locate best sidebar section in `docs/astro.config.mjs`) covering:
- What TOTP protects (password logins; app passwords/OAuth sessions exist separately and are not retroactively 2FA-gated—describe honestly).
- CLI setup/enable/status/disable examples.
- Backup codes: one-time, store offline, remaining count via status.
- Lockout: 5 failures → 5 min; backup code use clears lockout; TOTP code replay guard.
- Recovery: multi-tenant operator resets via admin dashboard/CLI (`reset-totp` plan 012); single-user uses `pds totp reset` with AUTH_TOKEN+password; warn about losing secrets.
- Dashboard/admin reference if web UI added.
Update CLI reference in `packages/pds/README.md` and template README link if appropriate (coordinate plan 007); add sidebar entry; verify docs build.

### 5. Tests

- CLI tests in `packages/pds/test/cli*` (existing CLI test config `vitest.config.cli.ts`): use existing CLI test harness/mock server or real worker fixture to exercise setup→enable→status→disable flows, backup code usage, error handling for missing/wrong code, reset with static token+password, and ensure secrets aren't printed unexpectedly/logged (capture stdout). Follow existing CLI test patterns.
- Server tests for new reset endpoint: requires static token/auth + valid password; rejects missing/wrong password, app-password/OAuth tokens, missing auth; clears TOTP and invalidates future TOTP logins while password login succeeds.
- Existing `totp-scoped-app-password.test.ts` remains green.
- If web page implemented: route/CSP/header/auth tests similar to passkey/dashboard tests; no secrets in storage (static asset check).

## Test plan

Unit/integration tests as above using Cloudflare test pool and CLI test mocks. Focus on security properties: full-session enforcement, operator recovery auth, no plaintext persistence, backup codes one-time, lockout/replay unchanged.

## Done criteria

- [ ] `pds totp setup|enable|status|disable` CLI commands work and print secrets/backup codes once with warnings; errors actionable.
- [ ] Safe single-user operator recovery path implemented and documented (no 2FA weakening for normal sessions; static/operator credentials + password confirm; multi-tenant uses admin reset).
- [ ] Optional personal security web UI implemented only with strict CSP/no persistent secrets, or explicitly documented as follow-up if deferred.
- [ ] Two-factor guide added to docs/sidebar with accurate protections, backup codes, lockout, recovery; README/CLI reference mentions commands.
- [ ] Tests cover CLI flows, reset endpoint auth/security, existing TOTP tests green; build/typecheck/lint/format pass.

## STOP conditions

- Existing TOTP endpoints/auth semantics differ (e.g. handlers no longer requireFullSession); reconcile before adding CLI/reset.
- CLI test harness cannot mock authenticated TOTP flows without major new test infrastructure; implement commands + unit/server tests and report CLI e2e gap.
- Adding single-user reset endpoint reveals an auth model conflict (e.g. static AUTH_TOKEN not accepted in CLI flows or multi-tenant accidentally exposed); STOP and report design instead of weakening 2FA.
- Web UI cannot be built safely within current PDS UI patterns; defer with docs and report.

## Maintenance notes

- Keep TOTP setup/disable UX consistent with server lockout/backup-code semantics; if new factors (WebAuthn-as-2FA/email) are added, update docs/CLI/recovery.
- Do not expose TOTP reset via app passwords or OAuth tokens; maintain full-session/operator-only guards and tests.
- Regenerate/rotate recovery docs if admin CLI/dashboard commands change in plan 012/010.
