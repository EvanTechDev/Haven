# 009 — Remove multi-tenant N+1 work in listRepos and per-request account setup

**Executor instructions:** Self-contained performance plan. Verify live `packages/pds/src/index.ts` and `tenant-admin.ts`/`tenant-directory.ts`/`account-do.ts` match Current state; STOP if changed. Only edit files in Scope. Preserve behavior and fail-closed auth.

**Drift check:** No `.git` metadata available; compare excerpts/line refs in `index.ts` multi-tenant middleware and `sync.listRepos` route, `tenant-admin.ts` `resolveTenant`/`openTenantConfig`, and `account-do.ts` `configureAccount` before editing.

## Status

- Priority: P2
- Effort: S–M
- Risk: LOW–MED (routing/auth initialization and listRepos response ordering/pagination must stay identical)
- Depends on: 001 (tests)
- Category: Performance
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

In multi-tenant mode:

1. **`com.atproto.sync.listRepos` N+1**: the route loads all accounts from the directory, filters/sorts/pages up to 500 (limit max 1000), then loops **sequentially**; for each account it calls `getTenantAccountDO` (which calls `resolveTenant` → directory RPC + AES-GCM decrypt, then `configureAccount` DO RPC), then does two sequential-ish RPCs (`repo().getStatus()` and `repo().getAccountStatus()`, wrapped in `Promise.all` but still per-account sequentially). For hundreds of tenants this is thousands of sequential DO RPCs and can exceed Worker CPU/subrequest limits/timeouts or make the endpoint very slow.
2. **Per-request overhead**: the multi-tenant middleware runs `resolveTenant` (directory lookup + config decrypt, possibly legacy re-seal write) for every identified request, creates a tenant env, calls `getAccountDO(...).configureAccount(...)` on every resolved request (even though `configureAccount` returns early once initialized), and also fires a best-effort token index write for the tenant's static auth token on every resolution. Hot paths pay multiple DO RPCs before reaching route work.

This plan addresses query/round-trip efficiency without caching security decisions in a way that breaks revocation or tenant updates.

## Current state

`packages/pds/src/index.ts`:
- Multi-tenant middleware lines ~311-555: resolves identifier, `resolveTenant(c.env, identifier)` (directory getAccount + open/seal config via `tenant-admin.ts`), builds `tenantEnv` overriding DID/HANDLE/AUTH_TOKEN/SIGNING_KEY/JWT_SECRET/PASSWORD_HASH/SPACES KEM, generates KEM if Spaces enabled and missing, sets `c.env = tenantEnv`, then best-effort `directory.putTokenIndex(hash, did, "auth-token")` on each resolve (no error propagated), then:
  ```ts
  const accountDO = getAccountDO(tenantEnv, tenant.did);
  await accountDO.configureAccount({ did: tenant.did, signingKey: tenant.config.signingKey });
  ```
  even though `configureAccount` (`account-do.ts:66+`) returns early if storage initialized with same identity.
- `listRepos` lines ~772-815:
  ```ts
  const accounts = (await directory.listAccounts()).filter(a => a.enabled).sort(...).filter(cursor);
  const page = accounts.slice(0, limit);
  for (const account of page) {
    const stub = await getTenantAccountDO(c.env, account.did); // resolveTenant+configureAccount
    if (!stub) continue;
    const [status, accountStatus] = await Promise.all([stub.repo().getStatus(), stub.repo().getAccountStatus()]);
    repos.push({ did: status.did, head: status.head, rev: status.rev, active: accountStatus.active, ...(inactive ? {status: ...} : {}) });
  }
  ```
  Note `getTenantAccountDO` (lines ~583-601) calls `resolveTenant` (directory RPC + decrypt) and `configureAccount` again for each account, even though `listAccounts()` already came from the directory and tenant config could be fetched more directly. Also `listRepos` limit default 500, max 1000; cursor pagination is by sorted DID.
- `tenant-admin.ts` `resolveTenant` (~1118) fetches account from directory, opens config, re-seals legacy config if needed; `getTenantAccountDO` available here.
- `tenant-directory.ts` has `listAccounts()` (returns all accounts; line ~648) and token index methods. Firehose directory use is separate.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build | `bun run build` |
| PDS unit tests | `bun run --filter @getcirrus/pds test:unit` |
| Targeted | `cd packages/pds && bunx vitest run test/tenant-isolation.test.ts test/tenant-features.test.ts test/storage.test.ts` |

## Scope

In scope:
- `packages/pds/src/index.ts` (middleware, `getTenantAccountDO`, listRepos route)
- `packages/pds/src/tenant-admin.ts` (helper for resolving account/tenant without redundant work if needed; batch/parallel helper)
- `packages/pds/src/account-do.ts` only if adding a cheap readiness check or making `configureAccount` idempotent without RPC (prefer keeping DO API stable; DO-side idempotency already returns early)
- Tests under `packages/pds/test/`

Out of scope:
- Changing public listRepos response shape, pagination cursor semantics, or active/takedown statuses
- Caching tenant config across requests in a way that serves stale/disabled accounts or breaks token index behavior (unless bounded with explicit invalidation; not required for this plan)
- Changing firehose multi-tenant aggregation
- Spaces admin N+1 (`getSpacesStatus` similar) — note as follow-up; can be included only if trivial and tests exist

## Git workflow

If git exists, branch `advisor/009-multitenant-performance`; do not push/PR. No `.git` here.

## Steps

### 1. Serve multi-tenant `listRepos` without per-account directory decrypt + configure round-trips

Preferred approach: have the directory expose the minimal account repo status needed for listRepos without resolving full sealed config for every account? However repo status lives in each account's AccountDurableObject, which needs the tenant DID/storage selection; `getAccountDO(env, did)` selects the DO by DID (and DATA_LOCATION jurisdiction/locationHint), so you do **not** need to decrypt tenant config (`resolveTenant`) to get a DO stub—only need the account DID and env bindings. Confirm:
- `getAccountDO(env, tenantDid)` only uses `env.DATA_LOCATION`, `env.MULTI_TENANT`, `env.ACCOUNT` namespace; it does not need tenant secrets.
- `configureAccount` is needed to initialize DO storage if not already initialized; for accounts that have already been created, storage may be initialized, but a newly created or reset DO might need configure with tenant signing key. Skipping configure blindly could break cold DOs. Options:
  a) Add a lightweight directory method returning accounts plus enough config? That still requires decrypting config; avoid if possible.
  b) For each account, fetch tenant config via a **bounded-concurrency** parallel batch (limit ~8-16) and call configureAccount + status RPCs concurrently, avoiding sequential loop. This still does directory+decrypt per account but reduces wall-clock dramatically and bounds concurrency/subrequests.
  c) Add an internal directory RPC to list account repo statuses? Directory doesn't hold repo status; would still fan out to account DOs from directory DO (maybe better central orchestration but more code).
  d) Make `getTenantAccountDO` accept pre-resolved tenant account (did + signingKey) from listAccounts if directory returns it; inspect `listAccounts()` shape—it may include sealed config but not decrypted signingKey. Don't weaken config sealing.
  e) Ensure DO storage is already configured at account creation time (create/did:web/migrate paths call configureAccount or initialize); if we can prove every enabled account's DO is initialized at creation, listRepos can call `getAccountDO(env, account.did)` directly and fetch status, skipping `resolveTenant`/configureAccount entirely. Verify all creation paths (`createTenantAccount` + admin create/did:web/migrate / createAccount route) initialize the account DO; also account DO wipe/delete or reset could leave it uninitialized. If uncertain, use bounded parallel resolve+configure or add a cheap `ensureConfigured` path only when status RPC fails with uninitialized error. Do not break cold DOs.

Recommended safe implementation:
- Refactor `listRepos` loop to bounded concurrency (e.g. worker pool limit 8 or `Promise.all` in chunks of 10–20; choose conservative limit relative to Cloudflare subrequest limits) while preserving result order (push by index/array).
- Avoid calling `resolveTenant`/`configureAccount` twice: replace `getTenantAccountDO` inside loop with a batch helper that resolves each tenant once (directory get + decrypt) and calls `configureAccount` once, concurrently bounded. Far fewer sequential RPCs even if same total RPCs.
- Better: if code inspection confirms all created accounts' DOs are configured at creation, call `getAccountDO({...c.env, DID: account.did} as PDSEnv, account.did)` directly for `repo().getStatus/getAccountStatus`; if any RPC indicates unconfigured (inspect `account-do.ts` error behavior; `configureAccount` initializes in `blockConcurrencyWhile`), fall back to `getTenantAccountDO` for that account. Add tests for fresh/initialized DO behavior.
- Keep filtering (`enabled` only), sorting by DID, cursor (`a.did > cursor`), page size max 1000, cursor returned only when more accounts remain (`accounts.length > limit`), response fields identical, and skip accounts whose stub cannot be resolved as today.
- Consider adding a reasonable max page size already capped; no `Promise.all` over 1000 without concurrency cap.

**Verify:** tests below assert ordering/cursor/fields and bounded concurrency.

### 2. Reduce per-request middleware overhead safely

In the multi-tenant middleware (~lines 480-535):
- **Token index write**: currently on every resolved request it computes `tokenDigest(tenant.config.authToken)` (async SHA-256) and fires `putTokenIndex` best-effort. The index write is only needed when the tenant was resolved via a method other than the token index (e.g. did/handle/login_hint) and the token isn't indexed yet. Move the `putTokenIndex` call into the branch where resolution happened via non-token-identifier (or at least skip it when resolution was via token index/identifier JWT). Inspect how `tenantResolved`/`identifier` is set; simplest: only index when `identifierSource` was URL param/JWT identity and tenant has authToken; add a test that indexed token resolution doesn't write every time if observable. If not easy to track source, remove per-request best-effort index write and rely on existing fallback path (`tenantDidForToken` legacy scan/backfill when token presented) — but verify static token routing still works for new tenants (either index at account creation/update when authToken generated, which is better: write token index in `createTenantAccount`, `reset-password`, and any authToken rotation, instead of per-request). Prefer indexing auth tokens at creation/rotation time; inspect `putTokenIndex` callers. Ensure existing deployments' tokens still resolve via fallback index/scan.
- **configureAccount per request**: each resolved tenant request calls `getAccountDO(tenantEnv, tenant.did).configureAccount(...)`. The DO already returns early after initialization, but it's still a DO RPC on every request. Verify whether account DOs are configured at creation/on first setup. If all creation paths configure, consider removing per-request `configureAccount` from middleware; if cold DOs/legacy accounts may need it, add a cheap process-local memoization? Worker isolates can be recycled and account config can change (signing key rotation), so in-memory cache could be stale; DO early-return is currently the correctness source. Alternative: keep configure on paths that actually mutate/config (creation, identity update) and skip on read-only requests? Risk: a fresh DO stub receiving a read before configure—if creation always configures before returning, safe. Verify all paths; if uncertain, keep configure but avoid redundant `resolveTenant` calls (listRepos main issue). Only make this change if tests/inspection prove initialization coverage; otherwise leave configure and document why (avoid dead risky optimization).
- **KEM generation on resolve**: middleware generates and persists Spaces KEM key if missing and Spaces enabled. This writes tenant config on a request; after first-time generation it stops, okay. Ensure no concurrent duplicate generation issue (could be outside scope).

**Verify:** tenant isolation/auth tests pass; static AUTH_TOKEN resolves multi-tenant without legacy scan/per-request write; new tenant token works immediately after creation/reset.

### 3. Tests

Use `packages/pds/test/tenant-isolation.test.ts` / `tenant-features.test.ts` harness (multi-tenant env/directory/DO bindings). Add:
1. **listRepos multi-tenant shape/order/pagination**: create several enabled accounts (and maybe a disabled one), call `/xrpc/com.atproto.sync.listRepos` with limits/cursor, assert only enabled accounts sorted by DID, fields (`did/head/rev/active/status`) match previous behavior, cursor semantics for >limit and no cursor on last page.
2. **listRepos does not skip cold DOs / handles many accounts**: create N accounts (e.g. 20–30 in test) and ensure all returned with valid status; if concurrency implementation introduces pooling, test with more accounts than pool size to cover batching and ordering.
3. **No duplicate resolution if observable**: if you refactor helper, unit-test helper preserves order and calls resolve/configure once per account; or instrument minimal counters if harness allows.
4. **Static token index at creation**: create tenant, immediately use returned tenant authToken on an authenticated route without prior URL-param request; succeeds. Reset-password rotates authToken and old token rejected/new works; token index updated.
5. **Existing auth/tenant tests** continue passing; disabled/taken-down accounts still appear correctly in listRepos status fields.

Avoid long-running tests; use small counts with controlled concurrency; if Cloudflare test pool limits prevent many accounts, test helper concurrency unit-level plus smaller integration.

**Verify:** targeted tests + full pds unit test suite.

### 4. Format/typecheck

Run formatter and typecheck; ensure no new lint/knip issues.

## Test plan

Add integration/unit tests as above in existing tenant test files. Primary invariants: response schema/order/cursor identical, disabled accounts filtered, state statuses preserved, fresh DOs configured when needed, static token routing/indexing works at creation/rotation without per-request writes.

## Done criteria

- [ ] Multi-tenant listRepos removes the sequential per-account RPC bottleneck: bounded concurrency and at most one tenant resolve/configure per account (or direct DO status where proven safe), preserving exact response/order/cursor semantics.
- [ ] Per-request token index write removed or limited to non-indexed path; auth tokens indexed at creation/rotation so static token resolution works immediately. Existing deployments/fallback scan still work.
- [ ] Per-request configureAccount removed only if initialization coverage is proven and tested; otherwise left with a documented rationale (no correctness regression).
- [ ] Tests cover listRepos ordering/cursor/filter/cold DO/many accounts and token index at creation/rotation.
- [ ] PDS unit tests, formatter, typecheck pass.

## STOP conditions

- `getAccountDO`/account initialization requires decrypted tenant signing key for every listRepos account and no safe bounded-parallel approach fits Worker subrequest limits; report measurements/reasoning and choose conservative bounded parallel + config resolve once.
- Removing per-request `configureAccount` risks uninitialized/cold DOs due to paths not initializing accounts; keep configure and report only the safe optimizations.
- Existing tests/fixtures cannot create multiple tenant accounts/DOs due to harness limitations; implement production changes, add helper unit tests, and report limited integration coverage.
- Live code structure differs (route moved/extracted/optimized already).

## Maintenance notes

- Any new account creation/rotation path must configure the DO and update token index if per-request writes are removed. Add helper functions (e.g. `indexTenantAuthToken`, `ensureAccountDO`) to centralize.
- Keep bounded concurrency limits conservative for Cloudflare Workers (CPU/subrequest limits); make the limit a named constant and document why.
- Consider similar bounded parallelism for Spaces `getSpacesStatus` (also lists spaces and fans out status RPCs) as a follow-up, not required here.
- Watch Durable Object RPC counts/Worker duration in production for listRepos; caching directory account lists or status with short TTL could be future work if still hot.
