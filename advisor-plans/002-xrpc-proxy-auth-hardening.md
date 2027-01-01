# 002 — Enforce session liveness and app-password scopes in the XRPC proxy

**Executor instructions:** This plan is self-contained. Verify the live file matches Current state, then implement the fix and regression tests. Only edit files in Scope. Run verification commands before finishing.

**Drift check:** No `.git` metadata is available; compare the excerpt/line references in `packages/pds/src/xrpc-proxy.ts` and `packages/pds/src/middleware/auth.ts` with live code. If the Bearer branch differs structurally, STOP and report.

## Status

- Priority: P1
- Effort: S
- Risk: LOW–MED
- Depends on: 001 (recommended so CI runs tests)
- Category: Security / correctness
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

ALL unrecognized `/xrpc/*` requests (and `getFeed`, `createReport`) go through `handleXrpcProxy`. Its DPoP branch verifies OAuth tokens and enforces `rpc:` scopes, but its `Bearer` branch accepts any session JWT with matching `sub` **without**:
1. Calling `isSessionLive`, so sessions revoked by logout, app-password revocation, password reset, or session deletion keep working through the proxy for up to the access-token lifetime (120 minutes), and the proxy will mint fresh outbound service JWTs signed with the PDS signing key for them.
2. Checking `payload.apf`/`payload.scope`, so a **granular/scoped app-password session JWT** (e.g. limited to repo writes) can call arbitrary proxied methods (AppView/chat/external services), bypassing the granular enforcement present in `requireAuth` and route handlers.

Static `AUTH_TOKEN` full trust is intentional and must remain unchanged. Unscoped legacy app-password/session tokens are full-trust in the rest of the codebase; this fix should align scoped app-password checks with the existing auth helpers, not invent new policy.

## Current state

`packages/pds/src/xrpc-proxy.ts:208-311` handles proxy auth. Relevant Bearer branch (lines ~260-304):

```ts
} else if (auth?.startsWith("Bearer ")) {
  const token = auth.slice(7);
  const serviceDid = `did:web:${c.env.PDS_HOSTNAME}`;

  try {
    if (token === c.env.AUTH_TOKEN) {
      userDid = c.env.DID;
    } else {
      const payload = await verifyAccessToken(token, c.env.JWT_SECRET, serviceDid);
      if (payload.sub && payload.sub === c.env.DID) {
        userDid = payload.sub;
      } else {
        return c.json({ error: "AuthenticationRequired", message: "Invalid token" }, 401);
      }
    }
  } catch (err) {
    if (err instanceof TokenExpiredError) {
      return c.json({ error: "ExpiredToken", message: err.message }, 400);
    }
    return c.json({ error: "AuthenticationRequired", message: "Invalid token" }, 401);
  }
}
```

Note `isSessionLive` is exported from `packages/pds/src/middleware/auth.ts` (lines 139-155) and imported nowhere in `xrpc-proxy.ts` today. `requireAuth` in that file calls `isSessionLive(c.env, payload)` and sets `method: payload.apf === true ? "app-password" : "session"`. Scoped app-password detection elsewhere (`isScopedAppPassword`) is:

```ts
auth?.method === "app-password" && !!auth.scope && !LEGACY_FULL_TRUST_SCOPES.has(auth.scope)
```

where `LEGACY_FULL_TRUST_SCOPES = new Set(["com.atproto.access"])`. Session access tokens carry `jti`, `sid`, `sub`, `scope`, optional `apf`. `permissionsFor(scope)` is from `@getcirrus/oauth-provider`; DPoP branch (~232-237) already does:

```ts
const permissions = permissionsFor(tokenData.scope);
for (const requiredLxm of requiredLxms) {
  permissions.assertRpc({ lxm: requiredLxm, aud: scopeAud });
}
```

Scope audience for auditing: `scopeAud` is `did#service_id`; for the DPoP path it asserts both `lxm` and `serviceLxm` when they differ. The Bearer path should do equivalent checks for scoped app-password tokens against `[lxm, serviceLxm]` as applicable (use the same `requiredLxms` rule as the DPoP branch) and return 403 `InsufficientScope` on `ScopeMissingError`.

Existing tests: `packages/pds/test/proxy.test.ts` covers proxy routing/headers/getFeed/createReport largely with static `authToken` and DPoP tokens; it does not test revoked session Bearer tokens or scoped app-password enforcement. Session creation/revocation test patterns are in `packages/pds/test/session.test.ts`.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build PDS | `bun run --filter @getcirrus/pds build` (or root `bun run build` if workspace deps need build) |
| Proxy tests | `bun run --filter @getcirrus/pds test:unit -- test/proxy.test.ts` (or `cd packages/pds && bunx vitest run test/proxy.test.ts`) |
| PDS unit tests | `bun run --filter @getcirrus/pds test:unit` |
| Full test | `bun run test` |

## Scope

In scope:
- `packages/pds/src/xrpc-proxy.ts`
- `packages/pds/test/proxy.test.ts` (and small helper reuse from existing tests)
- No changes to DPoP logic or static-token semantics

Out of scope:
- Spaces session liveness (`packages/pds/src/spaces.ts`, plan 005)
- OAuth token consumption/acks (plan 003)
- Adding service-JWT inbound acceptance to the proxy
- Changing `verifyAccessToken` or session token formats

## Git workflow

If a git checkout exists, branch `advisor/002-xrpc-proxy-auth-hardening`; do not push/PR. No `.git` here.

## Steps

### 1. Reuse liveness check for Bearer session JWTs

Import `isSessionLive` from `./middleware/auth`. In the Bearer branch after `verifyAccessToken` succeeds and `payload.sub === c.env.DID`:
- If `payload` is not live (`!(await isSessionLive(c.env, payload))`), return `401 {"error":"AuthenticationRequired","message":"Session has been revoked"}` matching `requireAuth`'s wording/status.
- Keep the static `AUTH_TOKEN` branch first and unchanged (no liveness concept for the shared operator token).
- Preserve the `TokenExpiredError` → 400 `ExpiredToken` behavior.

Caveat: `isSessionLive` requires the registered account DO getter (set in `index.ts` at module init). In unit tests, ensure proxy tests go through the same worker/env setup (or register the getter as other session tests do). If tests construct `handleXrpcProxy` with a raw `c.env` without `setAuthAccountDOGetter`, liveness will fail closed; configure the test the same way the production index does or add a test helper. Do not make liveness fail-open.

**Verify:** existing proxy tests written with static `authToken` still pass. Add/adjust session-token proxy tests (Step 3).

### 2. Enforce `rpc:` scopes for scoped app-password session JWTs

After verification/liveness, determine whether this token requires rpc checks:
- If `payload.apf === true` and `payload.scope` is a non-empty string **not** in the legacy full-trust set (`"com.atproto.access"`), treat it as scoped app-password.
- Parse with `permissionsFor(payload.scope)` inside try/catch. For required lxms use the same rule as DPoP: if `serviceLxm === lxm`, check `[lxm]`; otherwise `[lxm, serviceLxm]`. Assert `assertRpc({ lxm, aud: scopeAud })` for each.
- On `ScopeMissingError`, return `403` JSON `{ error: "InsufficientScope", message: ... }` consistent with the DPoP branch. On any other parse error, fail closed (401/403—do not silently proxy) rather than throwing a 500.
- Do not enforce rpc scopes for `apf` absent (password session) or legacy unscoped app passwords (`com.atproto.access`), matching existing full-trust behavior.
- Be careful: the DPoP branch wraps `try/catch` broadly and its outer catch returns 401 for thrown non-`ScopeMissingError`; choose clear behavior for malformed scope (return 401 `Invalid token` or 403) and document in code only if non-obvious. Keep it fail-closed.

If `auth` is absent, behavior stays unauthenticated proxy (allowed for public reads). If `auth` is present but invalid, existing code returns 401—preserve that.

**Verify:** add tests covering both allowed and denied scoped app-password proxy requests.

### 3. Regression tests in `packages/pds/test/proxy.test.ts`

Follow the existing test harness in that file (env bindings, `authToken`, mocked `DidResolver`, mocked global `fetch`). Inspect `packages/pds/test/session.test.ts` for how session tokens and account DO sessions are created/revoked; reuse helpers if exported or replicate minimal setup.

Add tests:
1. **Valid password session** (apf absent) can proxy a request and causes an outbound service JWT auth header (existing static test does this; add session variant).
2. **Revoked session rejected**: create a session (access+refresh), revoke it via `deleteSession`/store method or `revokeSessionFamily`, then call proxy with the access token → 401 `AuthenticationRequired`; wrapped `fetch` to upstream must not be called and no service JWT minted.
3. **Scoped app-password missing rpc scope rejected**: mint an access token with `apf: true` and a scope that lacks `rpc:` for the proxied lxm/audience (e.g. `repo:app.bsky.feed.post?action=create` via a real scoped app password + createSession, or construct a token through the same issuing path used by tests) → 403 `InsufficientScope`, no upstream fetch. Use real scopes supported by `permissionsFor`; do not invent invalid scope syntax.
4. **Scoped app-password with matching rpc scope allowed**: scope includes `rpc:<lxm>?aud=<did#service>` for the target proxy audience → upstream fetch called with Authorization Bearer service JWT. If testing `getFeed` with an override, cover both `lxm` and `serviceLxm` requirements (at least one negative test where only one is present).
5. **Unscoped legacy app password (`com.atproto.access`)** remains full trust and proxies (documents intentional compatibility).
6. **Static `AUTH_TOKEN`** remains unchanged (existing tests cover).

If session tests require Cloudflare Workers test pool setup, follow the existing `proxy.test.ts` describe/imports rather than creating a new pattern.

**Verify:** `cd packages/pds && bunx vitest run test/proxy.test.ts` passes; then `bun run --filter @getcirrus/pds test:unit`.

### 4. Format and typecheck

Run `bun run format` (or targeted `bun fmt` on changed files) and `bun run typecheck` (after plan 001) / package tsc check.

## Test plan

New regression tests:
- Revoked session rejected at proxy before upstream fetch.
- Scoped app-password denied without rpc scope, allowed with matching rpc scope.
- Legacy/unscoped and static tokens keep existing behavior.

Use `packages/pds/test/proxy.test.ts` as the home; reuse session helpers from `session.test.ts` where possible. Keep tests deterministic (mock DID resolver/fetch; no external network).

## Done criteria

- [ ] Bearer session JWT path calls `isSessionLive` and rejects revoked sessions with 401 before minting a service JWT or fetching upstream.
- [ ] Scoped app-password bearer tokens enforce `rpc:` scopes for the proxied method/audience (and override lxm when applicable), returning 403 `InsufficientScope`; static and legacy tokens unchanged.
- [ ] New tests in `packages/pds/test/proxy.test.ts` cover revoke, deny, allow, and legacy/static cases.
- [ ] `bunx vitest run test/proxy.test.ts` and PDS unit tests pass; formatter/typecheck clean.

## STOP conditions

- `verifyAccessToken` payload in the live code does not expose `scope`/`apf`/`jti`/`sid` as described.
- `isSessionLive` cannot be used from `xrpc-proxy.ts` without a circular import or missing initialization; report the dependency issue instead of duplicating a weaker check.
- Test harness cannot create/mock account DO sessions without a large refactor; report the blocker and keep production fix + unit-test scaffolding as a draft.

## Maintenance notes

- Any future proxy auth branch (new scheme, service JWT, etc.) must go through the same liveness + scope helpers. Consider factoring shared session verification out of `requireAuth` and `xrpc-proxy` later, but avoid a broad refactor here.
- If new auth methods or legacy scope values are added, update the legacy full-trust set consistently in `middleware/auth.ts` and this proxy (or better, extract a shared helper in a follow-up).
- Keep DPoP and Bearer scope checks in sync when proxy scope-audience rules change.
