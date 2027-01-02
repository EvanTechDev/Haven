# Plan 017: Bound OAuth client metadata/JWKS caching and fetch behavior

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving on. If
> any STOP condition occurs, stop and report. Update the status row in
> `advisor-plans/README.md` when done unless the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/oauth-provider/src/client-resolver.ts packages/oauth-provider/src/client-auth.ts`
> Compare against Current state; mismatch is a STOP condition.

## Status

- **Priority**: P1
- **Effort**: S–M
- **Risk**: MED (stale fallback exists for flaky client hosts)
- **Depends on**: none
- **Category**: security
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

OAuth clients are attacker-controlled URLs/DIDs. Today the PDS:
- trusts stale client metadata/JWKS forever when the client host is unreachable
  or returns 404 (so revoked redirect URIs or removed keys stay trusted),
- never evicts the module-level JWKS cache (unbounded memory),
- parses metadata JSON with no size cap, follows redirects on metadata/JWKS
  fetches, and has no overall deadline across retries.

These enable memory/CPU DoS and stale-trust attacks against the OAuth flow.

## Current state

- `packages/oauth-provider/src/client-resolver.ts:210-252`: retries 3× with
  5s timeout and 400ms/800ms backoff; on failure or `!response.ok` returns
  `staleCached` whenever `staleCached?.tokenEndpointAuthMethod !== undefined`
  (no age check). `response.json()` at line 256 has no size cap. Fetch at 217
  uses default redirects.
- `packages/oauth-provider/src/client-auth.ts:76-77`: module-level
  `const jwksCache = new Map<string, { jwks: RemoteJwks; expires: number }>();`
  never deletes entries. Lines 105–175: 3 attempts with 5s timeout,
  `redirect: "follow"` at 115, reads full `res.text()` then checks 64KB
  (buffers unbounded first), and on refresh failure returns stale `cached`
  regardless of age.
- Tests: `packages/oauth-provider/test/client-resolver.test.ts` and
  `client-auth.test.ts` (or similar). Use injected `fetch` stubs as they do.
- Conventions: errors thrown as `ClientResolutionError` /
  `ClientAuthError` with `invalid_client`.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| Typecheck | `bun run --filter @gethaven/oauth-provider typecheck` | exit 0 |
| Tests | `bun run --filter @gethaven/oauth-provider test` | all pass |

## Scope

- In: `packages/oauth-provider/src/client-resolver.ts`,
  `packages/oauth-provider/src/client-auth.ts`,
  `packages/oauth-provider/test/*` tests for these modules.
- Out: OAuth provider grant flows (`provider.ts`), PAR/passkey, PDS routes.

## Git workflow

Branch `advisor/017-oauth-client-metadata-jwks-hardening`; one commit per step;
no push/PR unless told.

## Steps

### Step 1: Add stale lifetime caps

In `client-resolver.ts`, define a max stale age (e.g. 24h) and only return
`staleCached` if `Date.now() - staleCached.cachedAt <= MAX_STALE_MS`. In
`client-auth.ts`, store `fetchedAt` alongside jwks and only fall back to stale
when within the same max age. Update comments.

**Verify**: `bun run --filter @gethaven/oauth-provider typecheck` → exit 0.

### Step 2: Bound the JWKS cache

In `client-auth.ts`, delete expired entries when the cache is touched and cap
the number of entries (e.g. 100); evict the oldest/least-recently-used entry
when full. Remove old entries rather than only overwriting.

**Verify**: `bun run --filter @gethaven/oauth-provider test` → pass.

### Step 3: Bound fetch response size and redirects

- Add a streaming/character-counted read helper (read `res.body` reader, abort
  past 64KB) and use it for metadata JSON in `client-resolver.ts` and JWKS in
  `client-auth.ts`.
- Use `redirect: "manual"` for both metadata and JWKS fetches (treat 3xx as
  failure); if existing tests assert redirect following, update them and note
  the behavior change.
- Add a total per-resolution deadline (e.g. 10s) across retry attempts.

**Verify**: `bun run --filter @gethaven/oauth-provider test` → pass.

### Step 4: Regression tests

Add tests: stale metadata older than max age is rejected; stale JWKS rejected;
cache evicts when over capacity; oversized metadata/JWKS rejected; redirect
response rejected; slow/retry chain respects deadline.

**Verify**: `bun run --filter @gethaven/oauth-provider test` → pass with new
tests.

## Test plan

Add cases in `packages/oauth-provider/test/client-resolver.test.ts` and
`client-auth.test.ts` using existing fetch-injection patterns. Assert rejection
error codes (`invalid_client`) and that stale values are not returned past cap.

## Done criteria

- [ ] Typecheck and tests exit 0
- [ ] `jwksCache` has eviction and stale age check
- [ ] Metadata and JWKS fetches use response size cap and `redirect: "manual"`
- [ ] New tests cover each regression
- [ ] Only in-scope files changed

## STOP conditions

- Existing tests intentionally depend on following redirects or indefinite
  stale fallback and the product owner documented that requirement — stop and
  report.
- A dependency change (e.g. adding a library) would be needed — stop; use
  built-in APIs only.

## Maintenance notes

- Client metadata fetch failures intentionally have retries for Workers egress
  IP reputation; keep the retry shape unless a change is scoped.
- If client metadata schema grows, revisit the 64KB cap.
