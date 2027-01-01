# 004 — Require DNS handle verification for standard multi-tenant account creation

**Executor instructions:** Self-contained plan. Verify the live files match Current state; if quote/line references differ, STOP and report. Only edit files in Scope. Preserve the documented invite-only admin flow and its intentionally invite-authorized `create`/`migrate` routes.

**Drift check:** No `.git` metadata is available; compare `packages/pds/src/index.ts`, `packages/pds/src/tenant-admin.ts`, `packages/pds/src/handle-policy.ts`, `packages/pds/src/tenant-directory.ts`, and relevant tests against Current state before editing.

## Status

- Priority: P1
- Effort: S–M
- Risk: MED (changes account activation semantics / response shape for `createAccount`)
- Depends on: 001 (recommended)
- Category: Security / correctness
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

In multi-tenant mode there are two account-creation paths:

- **Admin/invite onboarding** (`/admin/accounts/create` → DNS TXT check via `/admin/accounts/verify-handle`) creates the tenant disabled and only enables it after verifying the handle's `_atproto.<handle>` TXT record points at the DID.
- **Standard XRPC** `POST /xrpc/com.atproto.server.createAccount` calls `createTenantAccount(..., { activate: true })`. That helper consumes the invite, stores the account with `enabled = false`, submits the PLC genesis, and then unconditionally calls `setAccountEnabled(did, true)` when `activate` is true — with **no DNS TXT check**. The route then creates the repo, sets email, and immediately returns working `accessJwt`/`refreshJwt`.

`plans/in-progress/multi-tenant-pds.md` states onboarding requires DNS TXT handle verification before activation, and the operations guide describes accounts as disabled until verified. `handle-policy.ts` allows handles under external domains whose ownership is supposed to be proven by DNS TXT/well-known. As written, an invite holder can claim an unverified external handle and get a live account immediately.

## Current state

`packages/pds/src/index.ts:954-1055` (route `POST /xrpc/com.atproto.server.createAccount`) validates handle/password/inviteCode/domains via `handleDomains(env)` and `validateClaimableHandle`, then:

```ts
const result = await createTenantAccount(c.env, {
  invite: body.inviteCode,
  handle,
  password: body.password,
  activate: true,
  email: body.email?.toLowerCase(),
});
```

It then initializes the account DO and calls `server.issueSession(...)` returning `accessJwt`/`refreshJwt`. Single-user mode returns 501.

`packages/pds/src/tenant-admin.ts`:
- `createTenantAccount(env, input)` (~lines 98-235) consumes invite with `consumeInviteAndPutAccount(..., false)`, creates PLC identity/config sealed in directory, submits PLC genesis, then `if (input.activate) await tenants.setAccountEnabled(identity.did, true)`. No DNS check.
- `verifyHandleDns` (~lines 1035-1055) resolves TXT records for `_atproto.<handle>` and checks `did=<did>`; inspect the exact implementation/provider used (Cloudflare DNS or fetch) and reuse it rather than writing a second DNS client.
- `/admin/accounts/create` (~762-809) calls `createTenantAccount({ activate: false })`, returns `{ did, handle, recoveryKey, message }` telling admin to add DNS TXT and run verification.
- `/admin/accounts/verify-handle` (~971-1034) calls `verifyHandleDns`, checks PLC endpoint, and enables the account; returns `{ did, handle, active: true }` or error.
- `/admin/accounts/migrate` (~849-969) requires DNS TXT before creating the migration-pending tenant.

`packages/pds/src/handle-policy.ts` `validateClaimableHandle(env, handle)` rejects reserved/single-label/handle-domain rules but allows external-domain handles; read its comments before changing policy.

Existing tests: `packages/pds/test/tenant-features.test.ts` and `packages/pds/test/tenant-isolation.test.ts` cover invite creation/token index/etc., but not DNS verification on `createAccount`. Existing admin create/migrate routes intentionally do **not** call `isAdmin` (invite token authorizes them) — do not add `isAdmin` to those routes.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build workspace | `bun run build` |
| PDS unit tests | `bun run --filter @getcirrus/pds test:unit` |
| Targeted tests | `cd packages/pds && bunx vitest run test/tenant-features.test.ts test/tenant-isolation.test.ts` |

## Scope

In scope:
- `packages/pds/src/index.ts` (multi-tenant `createAccount` route)
- `packages/pds/src/tenant-admin.ts` (export/shared helper for handle DNS verification; adjust `createTenantAccount` if needed)
- `packages/pds/src/handle-policy.ts` only if policy/comment updates are required for platform-owned domains
- Tests in `packages/pds/test/`
- Docs only if the changed behavior needs a note in `docs/.../operate/multi-tenant.md` (coordinate with plan 007; do not create merge conflicts if both run; this plan may add a short note)

Out of scope:
- Adding admin-token auth to `/admin/accounts/create` or `/admin/accounts/migrate`
- Redesigning invite system or public signup
- Changing single-user mode
- Admin dashboard UI (plan 010)

## Git workflow

If git exists, branch `advisor/004-multitenant-handle-verification`; do not push/PR. No `.git` here.

## Steps

### 1. Choose and document activation behavior for standard `createAccount`

Default policy (matches documented onboarding): **do not enable the tenant or issue a session until the handle's DNS TXT `_atproto.<handle>` contains `did=<newDid>`** (reuse `verifyHandleDns`).

Recommended implementation with least protocol breakage:
1. In the standard route, call `createTenantAccount` with `activate: false` (so invite is consumed and tenant stored disabled, recovery key returned once, PLC genesis submitted).
2. After creation returns `ok`, verify DNS TXT for the new handle/DID using the shared helper. If it passes, `await tenants.setAccountEnabled(result.did, true)` (via a helper/export from tenant-admin or directory) and proceed with repo initialization, email, and session issuance as today.
3. If DNS verification fails:
   - Leave tenant disabled (do **not** initialize a live repo/session).
   - Return a clear 4xx error to the client (e.g. 400 `HandleVerificationFailed` with message explaining `_atproto.<handle>` TXT must contain `did=<did>`), including the one-time `recoveryKey`/`did` in the error payload (the old admin flow returns one-time recoveryKey; losing it would strand the account). Follow existing error shapes in index/tenant-admin.
   - Do not consume/wipe anything further; the admin can later call `/admin/accounts/verify-handle` after DNS is fixed.
   - Ensure no `accessJwt`/`refreshJwt` is issued for a disabled account.
4. Consider verifying DNS **before** `createTenantAccount` when possible (the DID is not known until PLC genesis; if helper needs DID, post-create verification is fine). Do not submit a second PLC genesis or duplicate accounts on retry.

Alternative if maintainer confirms platform-owned handles under `HANDLE_DOMAINS` are auto-verified by hosting: only require DNS for handles outside the configured handle domains; still never enable external-domain handles without verification. If you cannot tell from code/docs which policy is intended, implement the default for all handles (safest, matches plan text) and note the assumption in the level note/docs.

**Verify:** unit/integration tests below.

### 2. Share the DNS verification helper safely

Export the existing `verifyHandleDns` (or a named wrapper) from `tenant-admin.ts` so both `/admin/accounts/verify-handle` and `createAccount` use one implementation. Keep its timeout/error handling; if it currently throws on resolver failure, translate to a 400/502 response in the route without crashing. Do not log secrets. If DNS dependencies use `fetch` and tests need mocking, follow existing fetch mocking style in PDS tests.

Ensure `setAccountEnabled` is called only once and account state is consistent in directory + `tenant_accounts.enabled`; inspect `createTenantAccount` to confirm whether `activate` parameter should remain for admin flows/other callers. If `activate: true` is no longer used anywhere after this change, remove it or keep API but make it require an explicit verified flag so future callers cannot bypass accidentally. Prefer changing the helper to take an explicit `activate` only for trusted internal use and exposing a separate `activateVerifiedTenant` or keep route-level verification; avoid a helper that silently enables unverified tenants.

**Verify:** grep all `createTenantAccount(` callers and ensure each either passes `activate: false` or is intentionally trusted (admin/tests). Document in code comment only where non-obvious.

### 3. Tests

Add tests under `packages/pds/test/tenant-isolation.test.ts` or `tenant-features.test.ts` (follow their worker harness/miniflare/DO setup and multi-tenant env includes `ADMIN_TOKEN`, `ACCOUNT_ENCRYPTION_KEY`, `TENANTS`, `PDS_HOSTNAME`; mock outbound PLC fetch and DNS fetch if needed):
1. Standard `createAccount` with a valid invite, handle, password and **DNS TXT matching DID** activates account and returns session tokens. Because DID is generated at runtime, fetch mock can inspect the PLC operation or DNS query; alternatively stub the DNS helper/resolver at module boundary if tests inject fetch reasonably. Ensure DNS call name is `_atproto.<handle>`.
2. Same flow with DNS TXT wrong/missing → returns `HandleVerificationFailed` (or chosen error), response has no `accessJwt`, directory account remains disabled, and subsequent session login rejected; admin `/admin/accounts/verify-handle` after mocking correct DNS enables it (may require test harness direct directory call).
3. Invalid invite/handle cases remain rejected before/after as appropriate (existing behavior unchanged where possible).
4. Admin onboarding flow (`/admin/accounts/create` → verify-handle) still works; create/migrate remain accessible with invite token only (no admin token) as documented.

Tests should mock DNS deterministically and never hit real PLA/PLC/network. If the existing test harness cannot intercept the DNS fetch (e.g. hardcoded `fetch` inside tenant-admin), make the resolver fetch injectable minimally or mock global `fetch` matching the hostname used by `verifyHandleDns`; inspect `tenant-admin.ts:1035-1055` for the exact endpoint.

**Verify:** targeted tests + full pds unit tests pass.

### 4. Docs

If plan 007 has not already updated `operate/multi-tenant.md`, add a concise sentence that standard `createAccount` also requires DNS TXT verification before activation (and returns the recovery key if verification fails). Avoid editing the whole guide here.

## Test plan

- Happy-path `createAccount` with DNS TXT match returns sessions and enabled account.
- DNS mismatch/missing blocks activation, issues no session, leaves recoverable disabled tenant and recoveryKey.
- Admin verification flow unchanged and tested.
- Existing tenant tests remain green.

## Done criteria

- [ ] Standard multi-tenant `createAccount` cannot enable an account or return session tokens unless DNS TXT verification passes (or the documented platform-domain exception, if explicitly implemented/tested).
- [ ] DNS verification helper shared (no duplicated DNS code) and exported/used by verify-handle.
- [ ] Failures return a clear error including one-time did/recoveryKey, leave tenant disabled, and issue no tokens.
- [ ] Tests cover success, failure (no session/disabled), and admin verification; targeted + pds unit suites pass.
- [ ] No admin-token guard added to invite-authorized `create`/`migrate`; docs updated if needed.

## STOP conditions

- `verifyHandleDns` requires infrastructure not available in tests and cannot be mocked without editing beyond scope; implement injectable helper and report.
- Changing `createAccount` to require synchronous DNS creates unacceptable latency/behavior requirements discovered from docs/tests; report and propose an alternative (e.g. pending activation response/standard protocol constraints) before proceeding.
- The live code differs materially from the description (e.g. DNS check already added, or `createTenantAccount` activation changed); STOP.

## Maintenance notes

- Any new invite-based provisioning path must go through DNS verification before enabling external handles. Consider enforcing `enabled` inside directory/store when a handle is external rather than trusting callers.
- Keep the admin and standard createAccount flows sharing `createTenantAccount` + one verification helper to avoid drift.
- When adding new handle domains, update `handleDomains`, `validateClaimableHandle`, and tests.
