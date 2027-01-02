# Plan 026: Remove third-party TOTP QR requests and refresh expired portal sessions

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- apps/admin/src/AccountPortal.tsx`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P2
- **Effort**: S–M
- **Risk**: LOW
- **Depends on**: none
- **Category**: security / correctness
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

1. During TOTP setup, the portal renders the QR image by sending the full
   `otpauth://` URI — which embeds the TOTP shared secret — in a query string to
   `api.qrserver.com`. That leaks 2FA secrets to a third party and its logs.
2. The portal stores `refreshJwt` but never uses it; once the 2-hour access JWT
   expires, `handleApiError` logs the user out even though a valid 90-day
   refresh token and 7-day browser session exist. Users are forced to re-login
   every ~2 hours.

## Current state

- `apps/admin/src/AccountPortal.tsx`
  - Lines 459–462:

    ```ts
    const qrUrl = useMemo(() => {
      if (!totpSetup?.otpauthUri) return "";
      return `https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${encodeURIComponent(totpSetup.otpauthUri)}`;
    }, [totpSetup]);
    ```

    Rendered at lines 717–722 (`<img src={qrUrl} ...>`), alongside the manual
    secret at ~729.
  - Lines 156–187: `token = session?.accessJwt`; `handleApiError` logs out when
    message includes `expiredtoken` or `invalid token`.
  - Lines 189–230: `refreshData` calls `listAppPasswords`, `passkey/list`,
    `getTotpStatus`, `getSession` with access token via independent requests.
  - Lines 273–280: login stores `{ accessJwt, refreshJwt, handle, did }` via
    `saveSession`.
  - Lines 250–254: effect runs `refreshData(session.accessJwt)` on session
    change.
  - `xrpc<T>(path, { token, body })` helper returns parsed JSON or throws an
    Error whose message includes server error text.
- Admin app commands: Vite React app in `apps/admin` (see
  `apps/admin/package.json` scripts `dev`/`build`/`typecheck`); no unit test
  setup has been observed — verify before adding tests, otherwise rely on
  typecheck/build and a manual/automated smoke check only if existing infra
  supports it.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build admin | `bun run --filter @gethaven/admin build` (or workspace script — check `apps/admin/package.json` name) | exit 0 |
| Typecheck admin | `bun run --filter @gethaven/admin typecheck` (or `bunx tsc --noEmit` in `apps/admin`) | exit 0 |
| Root lint | `bun run lint` | exit 0 |
| Root format check | `bun run format:check` | exit 0 |

## Scope

**In scope**:
- `apps/admin/src/AccountPortal.tsx`
- Possibly a small new helper file under `apps/admin/src/` if you extract
  session refresh/API wrapper (preferred for clarity)
- Admin tests only if the app already has a test setup

**Out of scope**:
- PDS server auth/token endpoints (`xrpc/server.ts` already supports
  refreshSession).
- Admin dashboard pages other than AccountPortal.
- Adding new npm dependencies for QR rendering (do NOT add a QR library).

## Git workflow

Branch `advisor/026-account-portal-totp-and-session-refresh`; commit per step;
no push/PR.

## Steps

### Step 1: Stop sending TOTP setup data to a third party

Remove `qrUrl` and the `<img src={qrUrl}>` block. Keep the manual secret and
make the `otpauthUri` available for copy/paste alongside the secret (e.g. a
copy button + monospace text or an `<a href>` that does not auto-navigate).
Do not add any external network request for QR generation; do not add a QR
dependency. Ensure any user-visible text stays consistent with existing UI.

**Verify**: typecheck + build pass; `grep -n "qrserver" apps/admin/src/` returns
nothing.

### Step 2: Refresh access tokens using the stored refresh JWT

Add a client-side refresh routine:
- Call `POST /xrpc/com.atproto.server.refreshSession` with header
  `Authorization: Bearer ${session.refreshJwt}` and no body (or `{}` if the
  server requires JSON; check existing `xrpc` helper).
- On success parse `{ accessJwt, refreshJwt, ... }`, save the rotated pair with
  existing `saveSession`, update state, and retry the failed request once.
- On 401/"expired token" errors from `refreshData` (or any portal API call),
  attempt refresh before calling `logout()`. Only log out if refresh fails or
  no refresh token exists.
- Ensure concurrent failures don't trigger multiple refresh calls (share a
  single in-flight promise).
- Keep `handleApiError` behavior for non-auth errors (toast only).

**Verify**: typecheck + build pass.

### Step 3: Regression coverage / manual verification

If the admin app has a test runner, add tests for refresh-on-expiry and
single-flight refresh. If it does not, do NOT add a test framework; verify via
`tsc --noEmit`, build, and report the manual verification performed (or state
none was possible). Ensure `grep -n "refreshJwt" apps/admin/src/AccountPortal.tsx`
shows it is now read for refresh.

## Test plan

- No existing test setup was confirmed; check `apps/admin/package.json` before
  deciding. Do not introduce vitest just for this plan.
- Manual reasoning: expired access token triggers exactly one refreshSession
  request, rotated tokens persisted, failed refresh logs out.

## Done criteria

- [ ] Admin typecheck/build exit 0
- [ ] No `api.qrserver.com` or external QR request remains
- [ ] `refreshJwt` is used to refresh expired sessions before logout
- [ ] Root lint/format check exit 0
- [ ] Only in-scope files changed

## STOP conditions

- `refreshSession` endpoint requires a body/headers that the existing worker
  rejects for web sessions — stop and report the server response; do not change
  PDS server code under this plan.
- Removing the QR image breaks a documented requirement for scannable QR codes —
  stop and report; a local QR encoder needs its own plan/dependency decision.

## Maintenance notes

- TOTP secrets must never leave the browser except to the PDS `/xrpc` endpoint.
- If account portal API calls are added, route them through the shared
  refresh-aware request helper.
- Reviewer: confirm no external image/QR fetch is reintroduced and refresh
  rotation does not cause logout loops.
