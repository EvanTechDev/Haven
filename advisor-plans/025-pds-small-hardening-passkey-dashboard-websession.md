# Plan 025: Passkey token expiry, dashboard script escaping, and parallel remembered-account lookup

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/pds/src/passkey.ts packages/pds/src/account/store.ts packages/pds/src/account-do.ts packages/pds/src/dashboard.ts packages/pds/src/web-session.ts`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P3
- **Effort**: S
- **Risk**: LOW
- **Depends on**: none
- **Category**: security / correctness / perf
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

Three small PDS hardening items:
1. `getRegistrationOptions` consumes a passkey registration token and re-saves
   it with a fresh `Date.now() + TOKEN_TTL_MS`, so repeated visits to the
   registration link extend its lifetime indefinitely and leave a window where
   the token is briefly gone (non-atomic consume+save).
2. `renderDashboard` inlines `JSON.stringify(config)` into a `<script>` without
   escaping `<`, so a config value containing `</script>` could break out
   (currently config fields are validated, but this is standard hardening).
3. `rememberedAccounts` awaits up to 5 directory `getWebSession` RPCs
   sequentially on requests with no login hint, and recomputes hashes per
   iteration.

## Current state

- `packages/pds/src/passkey.ts:148-196`:

  ```ts
  const storage = await accountDO.account().consumePasskeyToken(token);
  if (!storage) return null;
  await accountDO.account().savePasskeyToken(
    token, storage.challenge, Date.now() + TOKEN_TTL_MS, storage.name ?? undefined,
  );
  ```

  `completePasskeyRegistration` consumes the token again (~line 211).
- `packages/pds/src/account/store.ts` — passkey token storage (passkey_tokens
  table, plaintext token PK, challenge, expires_at, name) and
  `consumePasskeyToken`/`savePasskeyToken`; `account-do.ts` exposes RPC wrappers.
  Inspect exact method signatures before adding a peek method.
- `packages/pds/src/dashboard.ts:1-12`:

  ```ts
  const configScript = `<script>window.__CIRRUS_CONFIG=${JSON.stringify(config)};</script>`;
  return dashboardHtml.replace("</head>", configScript + "\n</head>");
  ```

- `packages/pds/src/web-session.ts:69-86`:

  ```ts
  for (const token of sessionTokensFromRequest(request)) {
    const session = await dir.getWebSession(await hashUserCode(token)).catch(() => null);
    if (session && !accounts.some((a) => a.did === session.did)) {
      accounts.push({ ...session, token });
    }
  }
  ```
- Tests: `packages/pds/test/` passkey/dashboard/web-session tests (search
  `passkey`, `renderDashboard`, `rememberedAccounts`).

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| PDS typecheck | `bun run --filter @gethaven/pds typecheck` | exit 0 |
| PDS unit tests | `bun run --filter @gethaven/pds test:unit` | all pass |
| Lint | `bun run lint` | exit 0 |

## Scope

**In scope**:
- `packages/pds/src/passkey.ts`
- `packages/pds/src/account/store.ts` (peek method only)
- `packages/pds/src/account-do.ts` (expose peek method only)
- `packages/pds/src/dashboard.ts`
- `packages/pds/src/web-session.ts`
- `packages/pds/test/` new/updated tests

**Out of scope**:
- Passkey WebAuthn verification changes, TOTP, sessions schema.
- Dashboard HTML/CSS content changes.
- Directory schema changes.

## Git workflow

Branch `advisor/025-pds-small-hardening-passkey-dashboard-websession`; commit
per step; no push/PR.

## Steps

### Step 1: Stop extending passkey registration token TTL

Add a non-consuming `peekPasskeyToken(token)` (store method + DO RPC) that
returns the row only if `expires_at > Date.now()`. Change
`getRegistrationOptions` to call `peekPasskeyToken` and remove the
`savePasskeyToken` re-save entirely; the token is then consumed only by
`completePasskeyRegistration` (existing `consumePasskeyToken`). Ensure the
DO method's return type is `Rpc.Serializable`-compatible (plain object/null).
Add test: calling getRegistrationOptions twice does not extend expiry
(inspect stored row expiry or fake time), and expired token returns null.

**Verify**: `bun run --filter @gethaven/pds test:unit` → pass.

### Step 2: Escape dashboard inline config

In `renderDashboard`, serialize with
`JSON.stringify(config).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029")`.
Add unit test asserting a config field containing `</script><script>alert(1)</script>`
produces output without a raw `</script>` in the inline config (contains `\u003c`).

**Verify**: `bun run --filter @gethaven/pds test:unit` → pass.

### Step 3: Parallelize rememberedAccounts lookups

Compute `const tokens = sessionTokensFromRequest(request).slice(0, MAX_REMEMBERED_ACCOUNTS)`
and resolve `Promise.all(tokens.map(async (token) => ({ token, session: await
dir.getWebSession(await hashUserCode(token)).catch(() => null) })))`, then
filter in original order preserving de-duplication by DID. Keep return shape
and order identical. Add/adjust a test if existing tests stub `getWebSession`
sequentially, asserting behavior unchanged.

**Verify**: `bun run --filter @gethaven/pds test:unit` → pass.

## Test plan

- Passkey: reuse existing passkey test fixtures; assert token not renewed and
  consumed at completion.
- Dashboard: direct `renderDashboard` test.
- Web session: existing remembered accounts tests must remain green; add one
  for duplicates order if not already covered.

## Done criteria

- [ ] PDS typecheck + unit tests exit 0
- [ ] `getRegistrationOptions` no longer calls `savePasskeyToken`
- [ ] Dashboard inline config escapes `<`
- [ ] `rememberedAccounts` uses parallel lookup
- [ ] Only in-scope files changed

## STOP conditions

- `passkey_tokens` table lacks an expiry column or peek semantics differ from
  excerpt — stop and report schema.
- Adding a DO RPC requires updating a shared AccountDurableObject interface in
  another package — stop and report.

## Maintenance notes

- Passkey registration tokens stay single-use at completion; the GET page is
  now read-only with respect to token state. Keep it that way.
- Any new inline `<script>` data in dashboard templates must use the same
  escaping helper (consider extracting a small `serializeInlineJson`).
- `rememberedAccounts` ordering (most recent first) is part of cookie semantics;
  parallel resolution must not reorder.
