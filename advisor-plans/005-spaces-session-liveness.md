# 005 — Enforce session liveness and constant-time admin token checks in Spaces host

**Executor instructions:** Self-contained plan. Verify live `packages/pds/src/spaces.ts` matches Current state; STOP if structure differs. Only edit files in Scope. Keep existing auth behavior for DPoP OAuth, static `AUTH_TOKEN`, and app-password rejection.

**Drift check:** No `.git` metadata available; compare `spaces.ts` authentication/admin sections and `packages/pds/test/spaces.test.ts` / `spaces-adapter.test.ts` to Current state.

## Status

- Priority: P2
- Effort: S
- Risk: LOW
- Depends on: 001 (recommended)
- Category: Security
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

`packages/pds/src/spaces.ts` has two session-JWT verification paths that call `verifyAccessToken` directly and never call `isSessionLive`:
1. `createSpacesApp` `authenticate`: Bearer session JWTs (non-app-password) are trusted for `com.atproto.space.*` / `com.atproto.memberspace.*` routes.
2. `createSpacesAdminApp` `requireOperator`: single-user mode accepts session JWTs for `gg.mk.experimental.getSpacesStatus` / `spacesReset`.

Revoked/logged-out sessions (logout, password reset, app-password revocation) therefore remain valid for Space API access and the Spaces admin status/reset endpoints until access-token expiry (120 minutes). The admin multi-tenant check also compares `token === env.ADMIN_TOKEN` non-constant-time (minor: token is high-entropy and length-checked env validation, but easy to fix consistently with tenant-admin's timing-safe `isAdmin`).

Note: the main PDS `requireAuth` and plan 002's xrpc-proxy fix check liveness; bringing Spaces host checks in line closes the remaining gaps.

## Current state

`packages/pds/src/spaces.ts`:
- `createSpacesApp` `authenticate` (~lines 430-490) accepts DPoP OAuth tokens (subject === `env.DID`, space scopes), Bearer static `AUTH_TOKEN` (full trust), and Bearer session JWTs:
  - verifies with `verifyAccessToken(token, c.env.JWT_SECRET, serviceDid)`,
  - requires `payload.sub === c.env.DID`,
  - rejects `payload.apf === true` (app passwords) with 400 `InvalidToken`,
  - does **not** call `isSessionLive`.
- `createSpacesAdminApp` `requireOperator` (~lines 565-610):
  - multi-tenant: requires Bearer token matching `env.ADMIN_TOKEN` using plain `===` (no constant-time compare); no session path.
  - single-user: accepts static `AUTH_TOKEN` or session JWT with `verifyAccessToken`, `sub === env.DID`, `payload.apf !== true`; no `isSessionLive`.
- `isSessionLive` is exported from `packages/pds/src/middleware/auth.ts` and uses the registered Account DO getter to check the session record is unrevoked (`isSessionTokenLive(jti, sid, kind)`); it fails closed if no DO getter/fields. Import it into `spaces.ts` (check for circular imports: `spaces.ts` currently doesn't import middleware/auth; middleware/auth imports oauth/service-auth/session/types/account-do, not spaces, so this is safe—verify by build).

`packages/pds/src/tenant-admin.ts:38-48` has a timing-safe `isAdmin` helper (length check + XOR loop). You can extract/reuse a small constant-time compare helper or replicate the pattern inside spaces.ts for the ADMIN_TOKEN comparison.

Tests: `packages/pds/test/spaces.test.ts`, `packages/pds/test/spaces-adapter.test.ts` cover Spaces integration. Check for session/revocation test patterns in `packages/pds/test/session.test.ts` and admin spaces tests (if any).

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build workspace | `bun run build` |
| Spaces/PDS tests | `bun run --filter @getcirrus/pds test:unit` |
| Targeted | `cd packages/pds && bunx vitest run test/spaces.test.ts test/spaces-adapter.test.ts` |

## Scope

In scope:
- `packages/pds/src/spaces.ts`
- Possibly a tiny shared constant-time helper exported from `tenant-admin.ts` or a new util if appropriate (prefer no new file unless it avoids duplication)
- Tests under `packages/pds/test/`

Out of scope:
- Changing OAuth DPoP token verification (provider storage checks handle revocation already)
- Changing app-password rejection behavior in Space routes (apf sessions continue to be rejected)
- Enabling session cookies or new auth schemes
- Admin dashboard implementation (plan 010)

## Git workflow

If git exists, branch `advisor/005-spaces-session-liveness`; do not push/PR. No `.git` here.

## Steps

### 1. Add liveness check to Spaces app session auth

In `createSpacesApp` `authenticate` (or wherever the Bearer session JWT branch lives):
- After `verifyAccessToken` succeeds and `sub === env.DID` and `payload.apf !== true`, call `await isSessionLive(env, payload)` (use the same env/DID context; in multi-tenant, `c.env` has been swapped to tenant env by middleware, and `getAccountDO(env)` uses `env.DID` to select tenant DO—verify the DO getter set by index resolves the tenant account correctly).
- If not live, return the same 401 error shape used for invalid tokens (inspect existing status/error; likely `401` with `{ error: "InvalidToken"... }` or current `verifyAccessToken` failure response). Keep error messages generic/non-enumerating.
- Handle exceptions from `isSessionLive` as not live (the helper already catches and returns false, but don't bypass).
- Ensure static `AUTH_TOKEN` path remains full trust without liveness, and DPoP branch remains unchanged.

**Verify:** existing Spaces session tests pass; add revocation test in Step 3.

### 2. Add liveness to Spaces admin single-user session path and timing-safe admin token compare

In `createSpacesAdminApp` `requireOperator`:
- Single-user session-JWT branch: after `verifyAccessToken` + `sub === env.DID` + reject `apf === true`, call `await isSessionLive(env, payload)`; reject revoked sessions with the existing unauthorized response.
- Multi-tenant ADMIN_TOKEN branch: replace plain `token === env.ADMIN_TOKEN` with a constant-time comparison. Prefer reusing tenant-admin's timing-safe pattern (extract helper if clean) or implement a local `timingSafeEqual(a,b)` that verifies both strings, checks length equality, and XORs char codes. Ensure empty/missing token still rejected and no early return based on prefix content beyond length (length is not secret-critical, standard practice).
- Do not add liveness to static `AUTH_TOKEN` path (not a session).

**Verify:** tests below.

### 3. Tests

Locate existing Spaces host auth/admin tests in `packages/pds/test/spaces.test.ts` / `spaces-adapter.test.ts`. Use existing helpers to mint sessions/tokens and revoke them (e.g. through `AccountStore`/`AccountDurableObject` session methods or via `/xrpc/com.atproto.server.deleteSession`). Add:
1. **Spaces API rejects revoked session**: create a valid session for the account, call a Space route/auth-required endpoint with Bearer session JWT (follow existing route test pattern; choose a route that only requires session auth, e.g. listSpaces/memberspace route from existing tests) → success with live session; revoke the session (`deleteSession`/`revokeSessionFamily`/password reset path) → same request returns 401 (not allowed).
2. **Spaces API still accepts static AUTH_TOKEN** (existing tests likely cover; ensure unchanged) and rejects app-password session (`apf: true`) as before.
3. **Spaces admin status/reset single-user rejects revoked session**: call `getSpacesStatus` with a session JWT; works while live; after revoke returns unauthorized. If reset is destructive in test fixtures, use status only or reset on an empty index; follow existing fixtures.
4. **Multi-tenant admin token compare**: valid token works; wrong token rejected; exercise both same-length wrong token (constant-time comparison path) and different length. Ensure no behavior change for missing token.
5. **Multi-tenant spaces app liveness**: if multi-tenant fixture exists, ensure tenant-resolved session liveness uses tenant account DO (revoked tenant session rejected). If harness is complex, single-user plus unit test of helper sufficient; report coverage honestly.

Follow existing test setup; do not spin up real network. If session revocation test requires `setAuthAccountDOGetter` registration (production index registers it), make sure test harness initializes it via importing the worker entry/module as other tests do. If that's hard, add unit test around a small extracted helper that checks liveness using a mock DO getter. Prefer integration coverage.

**Verify:** targeted tests + `bun run --filter @getcirrus/pds test:unit`.

### 4. Format/typecheck

Run formatter and typecheck (post-001).

## Test plan

- Revoked session rejected for `createSpacesApp.authenticate` and `createSpacesAdminApp.requireOperator` (single-user).
- Live session still works; static token/DPoP paths unaffected; app-password rejection preserved.
- Multi-tenant admin token accepts correct, rejects wrong/same-length wrong/missing.
- Existing Spaces adapter tests remain green.

## Done criteria

- [ ] Both Spaces session-JWT verification paths check `isSessionLive` and reject revoked sessions with unauthorized response before handler work.
- [ ] Multi-tenant Spaces admin Bearer token comparison is constant-time and validates presence/length; no timing-unsafe `===` remains for `ADMIN_TOKEN`.
- [ ] Tests cover revoked vs live session for Spaces API and admin, wrong admin tokens, and existing auth modes.
- [ ] Formatter/typecheck/tests pass.

## STOP conditions

- Importing `isSessionLive` from middleware/auth causes a circular dependency/build failure; report and propose extracting the session liveness helper to a shared module (e.g. `session-liveness.ts`) as part of the fix.
- Test harness cannot set up account DO/session store for Spaces tests without major new infrastructure; implement production fix, add focused unit tests with a mocked DO getter, and report missing integration coverage.
- Live `spaces.ts` auth structure differs from the described functions.

## Maintenance notes

- Sessions verified in Spaces host must stay aligned with `middleware/auth.ts` (liveness, apf rejection, revocation on password reset/takedown). Consider extracting a shared `verifyBearerSession` helper later so proxy (002), Spaces (005), and routes share one implementation.
- Any future admin endpoints should reuse the constant-time admin token check and liveness checks.
