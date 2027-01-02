# Plan 024: Close PDS rate-limit gaps and bound XRPC proxy upstream fetches

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/pds/src/rate-limit.ts packages/pds/src/xrpc-proxy.ts`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P2
- **Effort**: S
- **Risk**: LOW
- **Depends on**: none (avoid overlapping edits with plan 019 on parity-routes;
  this plan only touches rate-limit.ts and xrpc-proxy.ts)
- **Category**: security / perf
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

- Many expensive/unauthenticated PDS endpoints have no rate-limit bucket:
  `requestPasswordReset` (sends email via Resend), `reserveSigningKey`/
  `reserveKemKey` (keygen + DO writes), `/xrpc/com.atproto.admin.*` and
  `/xrpc/internal.pds.*` (only `/admin/` prefix is bucketed), invite code
  creation, `importRepo`, and record writes.
- Outbound XRPC proxy `fetch` has no timeout and follows redirects by default,
  allowing hung upstream requests and possible forwarding of service JWT
  `Authorization` across a redirect.

## Current state

- `packages/pds/src/rate-limit.ts:22-69` — `RATE_LIMITS` buckets and
  `rateLimitBucket(path)` suffix/prefix mapping. Current buckets include
  createSession, createAccount, adminCreate, oauth*, passkeyAuth, uploadBlob,
  space, admin (only `path.startsWith("/admin/")`), codeVerify. No bucket for
  the endpoints listed above.
- `packages/pds/src/index.ts:205-267` — middleware applies
  `rateLimitBucket(c.req.path)` before body checks; requests without
  `CF-Connecting-IP` bypass limiter (documented for local dev/tests).
- `packages/pds/src/xrpc-proxy.ts:401-402` — outbound
  `fetch(targetUrl.toString(), reqInit)`; `resolveFeedGenDid` fetch uses
  `redirect: "manual"` but no timeout. Existing proxy strips auth headers listed
  in recon (verify around reqInit construction).
- Tests: search `packages/pds/test/` for `rate-limit` tests and proxy tests
  (`xrpc-proxy`); follow existing Hono app test patterns.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| PDS typecheck | `bun run --filter @gethaven/pds typecheck` | exit 0 |
| PDS unit tests | `bun run --filter @gethaven/pds test:unit` | all pass |
| Lint | `bun run lint` | exit 0 |

## Scope

**In scope**:
- `packages/pds/src/rate-limit.ts`
- `packages/pds/src/xrpc-proxy.ts`
- `packages/pds/test/` new/updated tests

**Out of scope**:
- Redesigning rate limiter storage (per-isolate Map is documented).
- Changing auth/session logic in xrpc-proxy (previous plan 002 already landed).
- `parity-routes.ts` (plan 019 owns it).

## Git workflow

Branch `advisor/024-pds-rate-limits-and-proxy-hardening`; commit per step; no
push/PR.

## Steps

### Step 1: Add missing rate-limit buckets

In `rate-limit.ts`:
- Add rules and path mappings: `requestPasswordReset`
  (`/xrpc/com.atproto.server.requestPasswordReset`, e.g. 10/5m),
  `reserveKey` (`/xrpc/com.atproto.server.reserveSigningKey` and
  `reserveKemKey`, e.g. 30/5m), `inviteCodes`
  (`createInviteCode`/`createInviteCodes`, e.g. 20/h), `importRepo`
  (`importRepo`, e.g. 10/h), and record writes
  (`createRecord`/`putRecord`/`deleteRecord`/`applyWrites`, e.g. 600/5m).
- Make `/xrpc/com.atproto.admin.` and `/xrpc/internal.pds.` prefixes map to the
  `admin` bucket (keep `/admin/` prefix too).
- Order checks so specific routes win over generic ones; verify suffix matching
  doesn't catch unrelated paths. Add unit tests in the rate-limit test file
  asserting bucket names for each path.

**Verify**: `bun run --filter @gethaven/pds test:unit` → pass.

### Step 2: Bound proxy and resolver fetches

In `xrpc-proxy.ts`:
- Add an `AbortSignal.timeout(...)` (e.g. 30_000ms) to the proxied upstream
  fetch; on TimeoutError/abort return the existing upstream error shape (match
  current catch handling).
- Use `redirect: "manual"` on that fetch and treat 3xx as an upstream failure
  (return error, do not follow) so `Authorization` is never forwarded across
  redirects.
- Add timeout to the `resolveFeedGenDid` fetch if missing.
- Add/extend tests: redirect response from upstream not followed; hanging fetch
  aborted (fake fetch respecting signal or short configurable timeout if
  introduced); normal proxy response unchanged.

**Verify**: `bun run --filter @gethaven/pds test:unit` → pass.

## Test plan

- Rate-limit tests: `rateLimitBucket` returns expected buckets/new routes.
- Proxy tests: redirect manual handling, timeout behavior, existing auth strip
  tests still pass.

## Done criteria

- [ ] PDS typecheck + unit tests exit 0
- [ ] `rateLimitBucket` covers all listed paths
- [ ] Proxied fetch has timeout and `redirect: "manual"`
- [ ] New tests exist and pass
- [ ] Only in-scope files changed

## STOP conditions

- Adding write rate limits breaks existing tests/clients because tests run
  without `CF-Connecting-IP` and rely on no limiting — tests should still pass
  since limiter skips when IP is null; if not, stop and report.
- Proxy timeout needs changing shared config/types outside scope — stop and use
  a local constant if possible, otherwise report.

## Maintenance notes

- New expensive/unauthenticated routes must be added to `RATE_LIMITS` and
  `rateLimitBucket`; reviewer should check prefix mapping ordering.
- The limiter remains a blunt per-isolate brake; do not claim global quotas.
