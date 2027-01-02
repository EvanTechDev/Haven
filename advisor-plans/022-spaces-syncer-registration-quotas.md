# Plan 022: Cap and coalesce Spaces syncer webhook registrations

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/spaces/src/routes.ts packages/spaces/src/space-do.ts`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P2
- **Effort**: M
- **Risk**: MED (notification delivery semantics)
- **Depends on**: plan 020 (same `routes.ts`; land 020 first)
- **Category**: security / perf
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

On public-read spaces, an unauthenticated caller can register unlimited
`(endpoint, token)` syncers. Every subsequent record/writer update inserts one
`notify_queue` row per registration inside the write transaction, and the alarm
only delivers 20 per pass — an attacker can create unbounded storage,
notification backlog, and outbound fetch traffic.

Goal: bound registrations per space, coalesce queue rows per registration, and
expire stale registrations.

## Current state

- `packages/spaces/src/routes.ts`
  - `authorizeSpaceSync` (~lines 1500–1634): parses `body.notify` with
    `parseNotify` (~1530). After authorization, if `notify` is new
    (`!(await stub.rpcGetNotifyRegistration(notify))`, ~1610) calls
    `confirmRegistration(ref, notify)`, then `rpcPutNotifyRegistration(notify,
    exp * 1000)` with the credential expiry (~1621–1626).
  - No cap on number of registrations or per endpoint.
- `packages/spaces/src/space-do.ts`
  - `rpcPutNotifyRegistration`/`rpcGetNotifyRegistration`/`rpcRemoveNotifyRegistration`
    methods exist; insert into `notify_registration` at ~1586.
  - `queueSpaceUpdate` at ~1689 inserts one `notify_queue` row per registration
    inside each write transaction.
  - Alarm handler (~line 68) delivers only 20 notifications per pass.
- Tests: `packages/spaces/test/` has sync/notify tests; model new tests on the
  existing `notifyRepoUpdate`/authorize notify tests with stubbed host and
  `runInDurableObject` helpers if used.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| Spaces typecheck | `bun run --filter @gethaven/spaces typecheck` | exit 0 |
| Spaces tests | `bun run --filter @gethaven/spaces test` | all pass |
| PDS unit tests | `bun run --filter @gethaven/pds test:unit` | all pass |

## Scope

**In scope**:
- `packages/spaces/src/routes.ts`
- `packages/spaces/src/space-do.ts` (notify registration/queue methods only)
- `packages/spaces/test/` new/updated tests

**Out of scope**:
- General read RPC consolidation (plan 023).
- Authentication/policy changes for space access.
- PDS-side notifier changes.

## Git workflow

Branch `advisor/022-spaces-syncer-registration-quotas`; commit per step; no
push/PR.

## Steps

### Step 1: Cap registrations per space

In `rpcPutNotifyRegistration` (or a new combined method called from routes),
enforce a maximum active registrations per space (e.g. `MAX_NOTIFY_REGISTRATIONS
= 16`). When at cap:
- if the same registration key already exists, renew it (update expiry) without
  counting a new slot;
- otherwise reject with an existing-appropriate `SpaceError`
  (e.g. `TooManyRegistrations`/`RateLimited` — choose an existing error class
  name used in `routes.ts`; if adding a new code, keep it descriptive and map
  to a 4xx in `errorResponse`).
Also enforce a maximum registrations per endpoint host (e.g. 8) and store
registration expiry consistently (already passed as `expiresAt`; ensure expired
rows are ignored/deleted by get/put/queue paths).

**Verify**: `bun run --filter @gethaven/spaces test` → pass.

### Step 2: Coalesce notification queue rows

Change `queueSpaceUpdate` so it does not accumulate duplicate pending rows per
registration for the same space/update: either `INSERT OR REPLACE`/upsert keyed
by registration (or delete older pending rows for that registration in the same
transaction before inserting the newest). Ensure delivery deletes/updates the
coalesced row correctly and ordering/rev semantics are preserved (latest rev
only). Inspect `notify_queue` schema and alarm delivery logic first; if queue
rows carry distinct required payload per rev, coalesce by keeping the latest.

**Verify**: Spaces tests pass; add test that two writes with one registration
leave at most one pending queue row (or deliver latest rev once).

### Step 3: Regression tests

Add tests: cap reached rejects new registration; re-registering existing
registration at cap renews; many registrations do not produce O(N) queue rows
for repeated updates; expired registration not queued/removed.

**Verify**: `bun run --filter @gethaven/spaces test` → all pass.

## Test plan

Use existing space host test harness and `runInDurableObject` (or DO RPC calls)
to inspect `notify_registration`/`notify_queue` row counts. Follow style of
existing notify tests.

## Done criteria

- [ ] Spaces typecheck + tests exit 0
- [ ] Registration cap constants and enforcement present in `space-do.ts`
- [ ] Queue no longer grows one row per registration per repeated update
- [ ] New tests cover cap, renewal, coalescing
- [ ] Only in-scope files changed

## STOP conditions

- `notify_queue` schema/delivery requires per-rev rows to be retained (e.g.
  receivers must replay every rev) — stop and report design tension; cap alone
  may still land if told.
- Adding a new `SpaceError` code requires changing the shared error module
  outside scope — stop and report, or reuse existing code if clearly suitable.

## Maintenance notes

- If max registrations needs per-space policy config, it currently is a
  constant; move to policy/meta later.
- Reviewer: verify coalescing cannot drop the latest update (must keep highest
  rev) and that expired registrations cannot block new slots.
