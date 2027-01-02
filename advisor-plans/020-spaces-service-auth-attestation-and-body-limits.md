# Plan 020: Enforce Spaces host authority, bound client attestations, and cap request bodies

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/spaces/src/routes.ts packages/spaces/src/attestation.ts`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P1
- **Effort**: S–M
- **Risk**: LOW
- **Depends on**: none
- **Category**: security
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

Three Spaces host hardening gaps:
1. `notifyCredentialsRevoked` trusts `serviceAuth.iss === ref.authority` but
   never asserts the URI authority is a host this server governs
   (`assertSpaceHost`), unlike `notifyRepoUpdate`. Any DID can mint a service
   JWT for itself and make the PDS instantiate arbitrary Space DOs and write
   revocation rows.
2. Client attestation verification accepts unbounded JSON response sizes and
   attacker-chosen far-future `exp`, letting replay rows accumulate durably;
   it also doesn't require `iat`/max lifetime.
3. Request body middleware only trusts `Content-Length`; chunked JSON/STAR
   requests bypass limits, and `readBody` buffers the whole body before checking
   the 100MB cap.

## Current state

- `packages/spaces/src/routes.ts`
  - Lines 1753–1793 `notifyCredentialsRevoked`: calls `requireServiceAuth`
    (lxm `CREDENTIALS_REVOKED_LXM`), checks `iss === ref.authority` and
    `aud === host.operatorDid`, then `host.getSpaceDO(ref.uri).rpcRevokeCredentials(...)`.
    No `assertSpaceHost(ref)` / `assertActiveSpaceHost(ref)` (contrast
    `notifyRepoUpdate` line 1709 `assertSpaceHost(ref)`).
  - Lines 273–296 body middleware reads `Content-Length` only; returns 413 if
    declared > limit (`MAX_SPACE_JSON_BODY_BYTES` or `MAX_IMPORT_BYTES + 1MB`);
    otherwise `await next()`.
  - Lines 2555–2575 `readBody`: parses Content-Length, then
    `await c.req.arrayBuffer()`, then checks `bytes.length > MAX_IMPORT_BYTES`.
  - JSON handlers across routes call `c.req.json()` directly (no wrapper).
- `packages/spaces/src/attestation.ts`
  - Lines 90–102 `boundedJson(url)`: fetch with `redirect: "manual"`,
    `AbortSignal.timeout(FETCH_TIMEOUT_MS)`, then `res.json()` with no size cap.
  - Lines 144–164: `jwtVerify` with `requiredClaims: ["jti", "exp"]` and
    `clockTolerance: 5`; no check on `exp - now`, no `iat` requirement; replay
    stored with `parsed.payload.exp` via `opts.checkReplay("attestation", ...)`.
  - `verifySpaceCredentialAuth`/`verifyDelegationToken` may also call replay
    with exp; check callers if clamping.
- Tests: `packages/spaces/test/` has route/host tests; find tests for
  `notifyRepoUpdate`, `notifyCredentialsRevoked`, attestation, and body limits
  and mirror their harness (`createSpaceRoutes` with a stub host).

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| Typecheck | `bun run --filter @gethaven/spaces typecheck` | exit 0 |
| Spaces tests | `bun run --filter @gethaven/spaces test` | all pass |
| PDS unit tests (host integration) | `bun run --filter @gethaven/pds test:unit` | all pass |
| Lint | `bun run lint` | exit 0 |

## Scope

**In scope**:
- `packages/spaces/src/routes.ts`
- `packages/spaces/src/attestation.ts`
- `packages/spaces/test/` new/updated tests

**Out of scope**:
- `packages/spaces/src/space-do.ts` (only touch if replay TTL clamping needs a
  change in `rpcCheckReplay` call contract across this and other token kinds —
  if so, STOP and report first)
- `packages/pds/src/spaces.ts` (foreign JWT verification; treated as correct)
- Syncer registration caps (plan 022), RPC consolidation (plan 023)

## Git workflow

Branch `advisor/020-spaces-service-auth-attestation-and-body-limits`; commit
per step; no push/PR.

## Steps

### Step 1: Assert space host on notifyCredentialsRevoked

Before `host.getSpaceDO(ref.uri)`, call `await assertSpaceHost(ref)` (and/or
`assertActiveSpaceHost(ref)` if that is the stricter check used by write routes;
match `notifyRepoUpdate`). Ensure no DO is created for ungoverned authorities.
Add test: foreign authority request with valid signature is rejected without
touching a DO; own authority still succeeds.

**Verify**: `bun run --filter @gethaven/spaces test` → pass.

### Step 2: Bound attestation JSON and lifetime

- Add a 64KB-capped streaming/utf8 text reader for `boundedJson` (throw
  `InvalidClientAttestation` on overflow).
- After `jwtVerify`, enforce a max lifetime (suggest 600s): require `iat` claim
  or reject; reject if `exp` > now + MAX_LIFETIME (with clockTolerance) and if
  `iat` is too far in past/future. Clamp the replay TTL passed to
  `checkReplay` to at most that bounded lifetime (e.g. `now + MAX_LIFETIME`
  instead of raw `exp`) so a compliant token's replay retention is bounded.
- Add tests: oversized metadata/JWKS rejected; far-future exp rejected; valid
  short-lived attestation accepted and replay second use rejected.

**Verify**: `bun run --filter @gethaven/spaces test` → pass.

### Step 3: Enforce actual body byte limits

- In routes middleware for non-import POST/PUT: if body is chunked (no
  Content-Length) or declared within limit, read a clone (`c.req.raw.clone()`)
  through a capping stream reader (like `readBodyWithLimit` in
  `packages/pds/src/http-body.ts` — reuse pattern, do not import cross-package
  unless already a dependency; copy small helper into spaces). On overflow
  return 413 JSON before `next()`. Skip this pre-read for import paths.
- In `readBody`: read `c.req.raw.body` reader chunks, counting bytes and
  aborting/cancelling past `MAX_IMPORT_BYTES` before concatenating; keep
  Content-Length early check.
- Add tests: declared oversized JSON rejected; chunked oversized JSON rejected
  (create Request with ReadableStream body and no content-length); `readBody`
  over-limit stream rejected without full buffer.

**Verify**: `bun run --filter @gethaven/spaces test` → pass.

## Test plan

Follow existing tests in `packages/spaces/test/` using `createSpaceRoutes` with
a fake host. Add named cases for host authority, attestation exp/size, and
chunked body limits. Run PDS unit tests to catch cross-package expectations.

## Done criteria

- [ ] Spaces typecheck + tests exit 0
- [ ] `notifyCredentialsRevoked` calls `assertSpaceHost`/`assertActiveSpaceHost`
- [ ] `boundedJson` enforces 64KB; attestation exp bounded; replay TTL clamped
- [ ] Chunked body over limit returns 413; `readBody` streams with cap
- [ ] Only in-scope files changed

## STOP conditions

- `assertSpaceHost` is not defined/exported in the routes module scope or
  requires host changes outside scope — stop and report.
- Existing attestation tests use long-lived tokens (>10 min) intentionally —
  stop and report with those tests' intent.
- `rpcCheckReplay` cannot accept a clamped exp without changing DO schema/RPC.

## Maintenance notes

- `notifyCredentialsRevoked` must keep `iss === ref.authority` and
  `aud === operatorDid`; assertSpaceHost only adds the host-domain check.
- Any new client attestation/token kind using replay storage must clamp TTL the
  same way.
- Body limit helper should be shared by any future spaces routes that read
  non-JSON bodies.
