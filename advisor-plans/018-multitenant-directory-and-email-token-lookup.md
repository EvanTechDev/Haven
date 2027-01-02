# Plan 018: Replace multi-tenant account/email-token scans with indexed directory lookups

> **Executor instructions**: Follow step by step, verify each step, stop on any
> STOP condition. Update the status row in `advisor-plans/README.md` unless the
> reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/pds/src/parity-routes.ts packages/pds/src/tenant-directory.ts packages/pds/src/tenant-token-index.ts packages/pds/src/account-do.ts packages/pds/src/account/store.ts`
> Mismatch with excerpts below = STOP.

## Status

- **Priority**: P1
- **Effort**: L
- **Risk**: MED (touches multi-tenant directory schema and token flows)
- **Depends on**: none (plan 019 depends on this)
- **Category**: perf / security
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

In multi-tenant mode, every account lookup loads every account row and scans in
JS (`resolveAccount`), and every email-token verification (password reset,
email confirm) loops over every account over DO RPC (`findAccountByToken`).
Cost grows O(N) per request and O(N×M) for `getAccountInfos`; it is also a DoS
amplifier. `searchAccounts` ignores its incoming cursor and filters in JS.

Adopting the unified directory query layer direction: add indexed lookup and
search methods to the directory, and index email tokens so a token resolves to
one account DID before one DO RPC.

Goal: all multi-tenant account lookup paths are O(1) or bounded SQL queries,
and email tokens resolve via the directory token index (with a time-bounded
legacy scan fallback like existing OAuth tokens).

## Current state

- `packages/pds/src/parity-routes.ts`
  - `listDirectoryAccounts(env)` ~152–175: single-tenant returns one account;
    multi-tenant calls `directory.listAccountsWithEmail()` (all rows).
  - `resolveAccount(env, identifier)` ~177–203: multi-tenant calls
    `resolveTenantAny` then `.find(item.did === tenant.did)` over the full list.
  - `findAccountByToken(env, token, kind)` ~238–292: hashes normalized token,
    lists ALL accounts, then for each account does `getAccountStub` (which
    calls `resolveTenantAny` + `configureAccount`) and one
    `stub.account().consumeEmailToken(tokenHash, kind)` RPC until matched.
  - `getAccountInfos` ~701–711 loops `resolveAccount` per DID.
  - `searchAccounts` ~1066–1092 ignores incoming `cursor`, filters all accounts
    in JS, returns `cursor: accounts[limit-1]?.did`.
- `packages/pds/src/tenant-directory.ts`
  - `initSchema` ~250–302 creates tables `tenant_accounts`, `tenant_token_index`,
    etc.; indexes existing: `idx_token_index_did`, `idx_web_sessions_did`,
    `idx_tenant_accounts_email`. `handle` has UNIQUE constraint; `did` is PK.
  - Existing methods ~582–657: `getAccount(identifier)` (did OR handle OR email),
    `getAccountAny(identifier)`, `getAccountByEmail(email)` return account rows;
    `directory.listAccountsWithEmail()` returns all rows for admin listings.
  - Invite consumption is transactional via `transactionSync`.
- `packages/pds/src/tenant-token-index.ts` — token index helpers
  (`putTokenIndex`, `lookupTenantDidForToken`, kinds for oauth access/refresh/
  code, passkey, auth-token); mirrors the pattern to copy for email tokens.
- `packages/pds/src/account/store.ts`: email tokens stored hashed (`email_tokens`
  table) inside account DO; `consumeEmailToken` marks single-use.
- Multi-tenant tests live under `packages/pds/test/` (search for
  `tenant-directory`, `multi-tenant`, `token-index` tests); use
  `cloudflare:test` `env`/`runInDurableObject` helpers per AGENTS.md.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| PDS typecheck | `bun run --filter @gethaven/pds typecheck` | exit 0 |
| PDS unit tests | `bun run --filter @gethaven/pds test:unit` | all pass |
| Full lint | `bun run lint` | exit 0 |

## Scope

**In scope**:
- `packages/pds/src/tenant-directory.ts`
- `packages/pds/src/tenant-token-index.ts`
- `packages/pds/src/parity-routes.ts`
- `packages/pds/src/index.ts` (only if wiring token index writes/reads is needed)
- `packages/pds/src/account/store.ts` / `account-do.ts` only if a small RPC is
  needed to verify/consume an email token for a known DID
- `packages/pds/test/` new/updated tests

**Out of scope**:
- OAuth token flows, Spaces routes, admin UI.
- Changing the account DO's schema beyond what is strictly needed.
- Altering single-tenant lookup behavior (keep it as-is unless sharing code).

## Git workflow

Branch `advisor/018-multitenant-directory-and-email-token-lookup`; commit per
step; no push/PR.

## Steps

### Step 1: Add directory lookup and search methods

Add to `tenant-directory.ts`:
- `getAccountRecord(didOrHandleOrEmail)` returning `{ did, handle, email, enabled }`
  via existing `getAccount...` methods (or a new SQL query), and
  `getAccountRecordByEmail(email)`.
- `searchAccounts(query, limit, cursor)` using SQL `WHERE` (did/handle/email
  contains via LIKE with escaped wildcards) and cursor on `did` (e.g.
  `WHERE did > ?` ordered by did), returning rows + next cursor.
Add any needed index (`handle` may already be UNIQUE auto-indexed; verify with
EXPLAIN/QUERY PLAN not required — just add `CREATE INDEX IF NOT EXISTS`.
Use parameterized SQL only.

**Verify**: PDS typecheck exits 0.

### Step 2: Route `resolveAccount`, `getAccountInfos`, `searchAccounts`, and `adminView` through directory methods

- `resolveAccount` multi-tenant: call `resolveTenantAny` / `resolveTenant` then
  `directory.getAccountRecord(identifier)` (or `getAccount(identifier)`) instead
  of listing all accounts. Preserve single-tenant branch.
- `getAccountInfos`: per-DID `resolveAccount` now O(1) each (keep structure).
- `searchAccounts`: use directory.searchAccounts when multi-tenant; pass
  `cursor` query param through; return cursor from SQL method. Single-tenant:
  keep current behavior, honoring cursor if present.
- Ensure returned account shape (`ResolvedAccount`) still has `did`, `handle`,
  `email`, `enabled`, optional `tenant`.

**Verify**: PDS unit tests pass; add/adjust test asserting searchAccounts second
page advances.

### Step 3: Index email tokens

Extend `tenant-token-index.ts` kinds with `"email-token"` (hash value is the
normalized token hash used by `consumeEmailToken`; do not store plaintext).
Write index entry when email tokens are issued (find all
`sendEmailToken`/`createEmailToken`/`requestPasswordReset`/`confirmEmail`
call sites in `parity-routes.ts` and wherever `changeEmail`/`requestEmailUpdate`
lives) and delete/mark consumed when token is consumed or expired. If there are
multiple email-token kinds (`reset_password`, `confirm_email`,
`delete_account`), include kind in the key or store kind as part of index value;
verify what `consumeEmailToken` expects.

**Verify**: PDS unit tests pass; add test that issuing a token writes an index
row and consuming removes/invalidates it.

### Step 4: Make `findAccountByToken` use the index with bounded fallback

- Look up token hash in directory token index → DID(s) → resolve tenant →
  single DO `consumeEmailToken` RPC.
- On index miss, fall back to scanning accounts ONLY inside a bounded legacy
  window (reuse `TOKEN_SCAN_UNTIL` env pattern from `tenantDidForToken` in
  `index.ts:278-324`); after expiry, return not-found without scanning.
  Remove temp token on successful scan like OAuth backfill.
- Keep rate limiting/response shapes unchanged.

**Verify**: PDS unit tests pass; new test: multi-tenant email token consumes
without scanning (assert via spy/stub count if harness allows, else assert
behavior and index writes).

## Test plan

- Directory tests: email-token index put/lookup/delete; searchAccounts cursor
  paging over >limit accounts; getAccountRecord returns email/enabled.
- Parity tests: resetPassword/confirmEmail with indexed token succeeds; unknown
  token returns existing error shape; legacy fallback still works before
  deadline.
- Follow existing multi-tenant test setup in `packages/pds/test/`.

## Done criteria

- [ ] `bun run --filter @gethaven/pds typecheck` exits 0
- [ ] `bun run --filter @gethaven/pds test:unit` exits 0
- [ ] `grep -n "listAccountsWithEmail" packages/pds/src/parity-routes.ts` shows
      no per-account lookup use (admin listings may keep using it)
- [ ] `findAccountByToken` no longer loops all accounts unconditionally
- [ ] `searchAccounts` uses incoming cursor
- [ ] Only in-scope files modified

## STOP conditions

- Email tokens are stored in a schema/hash form that cannot be indexed from the
  directory without changing account DO storage semantics — stop and report
  with what you found.
- Multi-tenant test setup cannot exercise directory token index writes without
  a bindings change — stop and report.
- Live line structure differs materially from excerpts.

## Maintenance notes

- New token kinds or new lookup paths must go through the directory index; do
  not reintroduce `listAccountsWithEmail()` for single-account resolution.
- The legacy scan window mirrors `TOKEN_SCAN_UNTIL`; if that env var semantics
  change, update both.
- Reviewer should scrutinize SQL wildcard escaping and cursor stability when
  rows are inserted/deleted.
