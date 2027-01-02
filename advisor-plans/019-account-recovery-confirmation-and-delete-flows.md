# Plan 019: Fix cross-account email confirmation, password-reset enumeration, and the dead account-delete link

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/pds/src/parity-routes.ts`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P1
- **Effort**: M
- **Risk**: LOW–MED (account lifecycle behavior)
- **Depends on**: plan 018 (directory email-token lookup/index)
- **Category**: security / correctness
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

1. **Cross-account email confirmation:** `POST /xrpc/com.atproto.server.confirmEmail`
   requires a session but never checks that the confirmed email-token belongs to
   the authenticated DID. Any logged-in user who obtains/guesses a token can
   change another account's email.
2. **Enumeration:** `requestPasswordReset` returns a distinct 400
   "account does not have an email address" for unknown/no-email accounts vs
   200 on success, revealing whether an account/email exists.
3. **Dead delete link:** `requestAccountDelete` emails a link to
   `/account/delete?token=...` with token kind `delete_account`, but no such
   route exists anywhere; users cannot complete deletion.

This plan finishes the account self-service direction: routes consistent with
the existing reset/confirm pages and response shapes.

## Current state

- `packages/pds/src/parity-routes.ts`
  - Lines ~423–453 `requestPasswordReset`: resolves account; if missing/no email
    returns 400 with message `account does not have an email address`; else
    sends email and returns `{}`.
  - Lines ~471–484 `resetPassword` (xrpc): uses `findAccountByToken(env, token,
    "reset_password")` (from plan 018's indexed path) then sets password hash,
    revokes sessions, updates tenant config.
  - Lines ~485–510 `confirmEmail` (xrpc): `requireAuth`, calls
    `findAccountByToken(c.env, body.token, "confirm_email")`, compares
    `found.email.toLowerCase() !== body.email.toLowerCase()`, then mutates
    `found` account (`setAccountSettings({ emailConfirmed: true })`,
    `setEmail`, directory `setAccountEmail`). **No check `found.did ===
    auth.did`.**
  - Lines ~512–544 `requestAccountDelete`: `requireAuth` +
    `requireFullSession`; creates token kind `delete_account` and emails link
    `${appUrl(env)}/account/delete?token=${encodeURIComponent(token)}`.
  - Web pages at lines ~1213–1375: `accountPage()` helper sets CSP, no-store;
    `escapePageHtml` at ~1380; routes `/account/reset-password`,
    `/account/confirm-email` (GET+POST). No `/account/delete` handler.
- Admin delete implementation exists in `parity-routes.ts` around
  `deleteAccount` / lines ~700–800 (search `deleteAccount` and
  `deleteAccountRecord` / tombstone helpers). Reuse that logic rather than
  inventing a new deletion mechanism. The account DO has session revocation
  (`revokeAllSessions`) and directory has `removeAccount`/tombstone methods
  (search `tenant_tombstones` in `tenant-directory.ts`).
- Tests: `packages/pds/test/` includes parity/account tests; find the closest
  existing route tests (search `reset-password`, `confirmEmail`) and follow
  their `app.request(...)` patterns.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| Typecheck | `bun run --filter @gethaven/pds typecheck` | exit 0 |
| Unit tests | `bun run --filter @gethaven/pds test:unit` | all pass |
| Lint | `bun run lint` | exit 0 |

## Scope

**In scope**:
- `packages/pds/src/parity-routes.ts`
- `packages/pds/test/` new/updated tests
- `packages/pds/src/email.tsx` only if link/email text needs matching change
- `packages/pds/src/rate-limit.ts` NOT here (plan 024 handles rate limits)

**Out of scope**:
- Directory/DO schema changes (plan 018 adds email-token index; depend on it).
- Admin UI/AccountPortal changes (plan 026).
- Changing token entropy or email provider.

## Git workflow

Branch `advisor/019-account-recovery-confirmation-and-delete-flows`; commit per
step; no push/PR.

## Steps

### Step 1: Bind xrpc confirmEmail to the authenticated DID

Replace the `findAccountByToken` scan with a DID-bound check: resolve/obtain the
account stub for `auth.did` (use the helpers already in `parity-routes.ts`:
`resolveAccount` / `getAccountStub`) and call `consumeEmailToken(tokenHash,
"confirm_email")` on `auth.did`'s account only, checking the consumed token's
email matches `body.email` (the DO's `consumeEmailToken` returns the token row
or null — inspect `account-do.ts` / `account/store.ts` for its return shape).
If the DO API only marks used and returns boolean, add a small
`consumeEmailTokenForEmail`/return-email behavior inside `account-do.ts` and
`account/store.ts` (allowed if needed; keep parameterized SQL). Ensure failure
path returns the same 400 error shape as today. Keep `requireAuth`.

**Verify**: typecheck exits 0; run targeted parity tests.

### Step 2: Make requestPasswordReset non-enumerating

For unknown account, account without email, or email sending failure conditions
that are account-existence dependent, return the same success response (`{}`,
200) as when an email is sent; still send email only when account has an email.
Do not log full reset tokens. (Keep `/account/delete` request behavior
unchanged — it is authenticated.)

**Verify**: typecheck exits 0; new test asserts unknown identifier and known
identifier without email both get 200 `{}`.

### Step 3: Implement `/account/delete` GET and POST pages

Mirror the reset-password page pattern (`accountPage`, `escapePageHtml`, CSP,
no-store):
- `GET /account/delete?token=`: if missing token show 400 page; else render a
  confirmation form (hidden token, POST to `/account/delete`) explaining account
  deletion is irreversible.
- `POST /account/delete` (formData): validate token non-empty; consume token
  kind `delete_account` via the indexed persistent lookup from plan 018
  (`findAccountByToken`) or a DID-bound equivalent if link carries no DID
  (token → account). Perform deletion using the same code path as admin
  `deleteAccount`: revoke sessions, clear account data/DO state and directory
  record/tombstone per existing helpers; update tenant config/mark disabled
  consistently with existing deleteAccount. If deletion is multi-tenant and
  needs PLC/DID cleanup, reuse the existing admin `deleteAccount` helper body.
  Return success page. Ensure token is single-use before/around deletion.

**Verify**: typecheck exits 0; tests: GET renders form, POST with valid token
deletes account, POST with invalid/reused token shows error page without
mutation.

### Step 4: Regression tests

Add tests for:
- confirmEmail with session A + token belonging to B is rejected (no B mutation).
- confirmEmail with session A + own token succeeds.
- requestPasswordReset unknown/no-email returns 200 `{}`.
- `/account/delete` GET/POST happy path and invalid token.

**Verify**: `bun run --filter @gethaven/pds test:unit` → all pass.

## Test plan

Use existing PDS route test patterns (`app.request`, migration/fixture setup).
Create tests in an appropriate parity/account test file, following neighboring
test fixtures. Assert stored account state changes/does not change via DO RPC
reads or directory reads.

## Done criteria

- [ ] Typecheck + unit tests exit 0
- [ ] `grep -n "found.did === auth.did" packages/pds/src/parity-routes.ts`
      (or equivalent DID-bound consume) present in confirmEmail
- [ ] `grep -n "account/delete" packages/pds/src/parity-routes.ts` shows GET+POST routes
- [ ] requestPasswordReset has no existence-dependent 400 message
- [ ] Only in-scope files changed

## STOP conditions

- Existing admin `deleteAccount` requires PLC/DNS steps that cannot be reused
  without touching out-of-scope modules or secrets — stop and report the exact
  gap, implementing only Steps 1–2 after report if instructed (do not
  half-implement deletion).
- `consumeEmailToken` cannot return token email and changing its contract breaks
  other callers in ways not fixable inside `account/store.ts`/`account-do.ts`.
- Live code differs from excerpts.

## Maintenance notes

- New email token kinds must be single-use and DID-bound where the request is
  authenticated.
- Keep `requestPasswordReset` response timing/response uniform; future clients
  depend on 200 `{}`.
- Reviewer: check deletion actually clears sessions and directory record, and
  that token is consumed before any mutation.
