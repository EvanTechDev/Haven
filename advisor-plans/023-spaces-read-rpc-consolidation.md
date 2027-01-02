# Plan 023: Consolidate Spaces read/write preflight Durable Object RPCs

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/spaces/src/routes.ts packages/spaces/src/space-do.ts`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P2
- **Effort**: M–L
- **Risk**: MED (RPC contract changes across routes/DO)
- **Depends on**: plans 020 and 022 (same files; land first)
- **Category**: perf / correctness
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

Every space read performs 3 sequential DO RPCs (revocation check, meta/exists
check, then data fetch); `listSpaces` fans out up to 100 concurrent DO calls;
`putRecord` does 2 extra preflight RPCs to guess create-vs-update before the DO
re-checks, creating a TOCTOU race where scope authorization can mismatch the
actual write. Consolidating these calls cuts dominant latency/cost and removes
the race.

Adopting the Spaces RPC-consolidation direction.

## Current state

- `packages/spaces/src/routes.ts`
  - `credentialAuth` (~325–333) calls `verifySpaceCredentialAuth(... checkRevoked:
    (jti) => stub.rpcIsCredentialRevoked(jti))`. `readAuth` (~341–361) runs
    either credential auth or session scope check.
  - Read handlers call `requireRepoExists`/`rpcGetMeta` before data RPC
    (`rpcGetRecord` ~1174, `rpcListRecords` ~1204).
  - `putRecord` (~861–870): calls `rpcGetMeta` then `rpcGetRecord` to set
    `action: exists ? "update" : "create"`, then `runWrites` checks scope, then
    `rpcApplyWrites` re-checks existence inside DO (`space-do.ts:444-462`, with
    `preparePut` at ~1099–1121).
  - `listSpaces` (~2132–2144): `Promise.all(accepted.map(async space => { const
    view = await host.getSpaceDO(space.uri).rpcGetSpaceView(); ... }))`.
- `packages/spaces/src/space-do.ts` — DO RPC methods for meta, record, writes,
  revocation, space view. Inspect exact signatures before adding combined
  methods; keep `Rpc.Serializable` return types per AGENTS.md.
- Tests: `packages/spaces/test/` route/DO tests; update expectations for new
  method calls only where stubs are hand-written.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| Spaces typecheck | `bun run --filter @gethaven/spaces typecheck` | exit 0 |
| Spaces tests | `bun run --filter @gethaven/spaces test` | all pass |
| PDS unit tests | `bun run --filter @gethaven/pds test:unit` | exit 0 |

## Scope

**In scope**:
- `packages/spaces/src/routes.ts`
- `packages/spaces/src/space-do.ts`
- `packages/spaces/test/` new/updated tests

**Out of scope**:
- Changing authorization policy semantics.
- Spaces index/directory DO if it does not already expose a batching point
  (see Step 3 STOP).
- Other packages' RPC surfaces.

## Git workflow

Branch `advisor/023-spaces-read-rpc-consolidation`; commit per step; no push/PR.

## Steps

### Step 1: Combine credential revocation + space meta preflight

Add a DO RPC (e.g. `rpcCheckCredentialAndGetMeta(jti)`) that atomically returns
`{ revoked, meta }` (or meta only when not revoked) in one call. Update
`credentialAuth`/read handlers so reads that need `rpcGetMeta` use this
combined call (keep a separate `rpcIsCredentialRevoked` only if other methods
still need it). Ensure the DO error shape matches existing `SpaceError` mapping
(e.g. return revoked flag, let route throw same Forbidden/Unauthorized error as
today).

**Verify**: `bun run --filter @gethaven/spaces test` → pass.

### Step 2: Remove putRecord create/update preflight race

Move existence detection and scope enforcement into one DO RPC: either extend
`rpcApplyWrites` input with the caller's allowed actions/permissions (e.g.
`allowedActions: ("create"|"update")[]` or scopes) and have the DO transaction
determine actual action, fail if not allowed, and apply; or add a
`rpcPrepareAndApply` method. The route must no longer call `rpcGetMeta` +
`rpcGetRecord` preflight for this decision. On conflict/concurrent create,
return the correct existing SpaceError (`RecordAlreadyExists`/`RecordNotFound`)
without partial writes. Keep session/credential scope checks equivalent: if a
caller can only create, an update must be rejected and vice versa.

**Verify**: Spaces tests pass; add concurrency/flip test: existing record with
create-only scope rejected; absent record with update-only scope rejected;
upsert with both scopes succeeds.

### Step 3: Reduce listSpaces DO fan-out

Replace per-space `rpcGetSpaceView` fan-out in `listSpaces` with a batched
path if the spaces index DO can fetch views for a page of URIs in one RPC (add
`rpcGetSpaceViews(uris)` to the index/space-list DO and have it query space DOs
or return stored view fields). If the index DO has no access to space data and
would still need N DO calls, instead: bound concurrency (e.g. 10 at a time) and
leave a comment; STOP and report if the design cannot batch without cross-DO
changes.

**Verify**: `bun run --filter @gethaven/spaces test` → pass.

## Test plan

- Update/add DO and route tests for combined preflight and apply RPC.
- Test revoked credential is still rejected with the same error as before.
- Test putRecord scopes for create/update race semantics.
- Test listSpaces still returns identical JSON shape.

## Done criteria

- [ ] Spaces typecheck + tests exit 0
- [ ] Read path no longer does separate revocation + meta RPCs where combined
      RPC is used
- [ ] putRecord no longer relies on a route-level exists preflight for scope
- [ ] listSpaces fan-out reduced per Step 3
- [ ] New regression tests pass
- [ ] Only in-scope files changed

## STOP conditions

- Combining revocation and meta check would change error semantics observable
  by clients (e.g. different status/error codes) — stop and report.
- `rpcApplyWrites` scope checks live in a shared helper outside spaces package —
  stop and report if the change requires editing it.
- Space DO RPC / Rpc.Serializable typing makes multi-method changes break PDS
  Spaces host types in another package — stop and report.

## Maintenance notes

- Any new read endpoint should use the combined preflight RPC rather than
  stacking separate checks.
- Keep create/update authorization atomic with the write transaction; reviewers
  should reject reintroducing route-level existence preflights.
