# Plan 021: Stop accepting unauthenticated plaintext in encrypted Spaces and clean up staged blob plaintext

> **Executor instructions**: Follow step by step, verify every step, stop on
> STOP conditions. Update the status row in `advisor-plans/README.md` unless
> the reviewer maintains it.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/spaces/src/encryption.ts packages/spaces/src/space-do.ts packages/spaces/src/routes.ts packages/pds/src/repo/blobs.ts`
> Mismatch with excerpts = STOP.

## Status

- **Priority**: P2
- **Effort**: M
- **Risk**: MED (existing spaces may contain legacy plaintext)
- **Depends on**: plan 020 (same Spaces route file; land 020 first to avoid conflicts)
- **Category**: security
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

Encryption-at-rest for Spaces is bypassable: any stored bytes without the `CSE1`
magic are returned as plaintext (no AEAD check), so an attacker with DO SQLite
or R2 write access can downgrade ciphertext to plaintext. Also, uploaded space
blobs are stored plaintext under `${did}/staged/{cid}` and only removed by a
7-day R2 lifecycle rule.

Goal: once a space uses encryption, plaintext is rejected (fail closed) with a
legacy migration path; staged blob copies are deleted after promotion instead
of lingering for days.

## Current state

- `packages/spaces/src/encryption.ts:127-137`: `decryptSpaceBytes(key, stored,
  aad)` immediately returns `stored` when `!isEncryptedSpaceBytes(stored)`
  (legacy compatibility). `encryptSpaceBytes` prepends `MAGIC` + IV + AES-GCM
  ciphertext with AAD.
- `packages/spaces/src/space-do.ts:175,231`: record/writer decryption paths
  short-circuit to raw bytes when `!isEncryptedSpaceBytes(...)` (verify exact
  lines before editing).
- `packages/spaces/src/routes.ts:1465`: `getBlob` serves any blob lacking
  `customMetadata.encrypted === "1"` directly.
- `packages/pds/src/repo/blobs.ts:71-87`: R2 layout comment — uploads land in
  `${did}/staged/${cid}`, promoted (copied) to `${did}/${cid}` on first record
  reference; staged copies rely on an R2 lifecycle rule after seven days.
  Sweep at ~245 runs only after 7 days.
- Spaces tests in `packages/spaces/test/` (encryption/space-do tests) and PDS
  blob tests in `packages/pds/test/`.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build | `bun run build` | exit 0 |
| Spaces typecheck | `bun run --filter @gethaven/spaces typecheck` | exit 0 |
| Spaces tests | `bun run --filter @gethaven/spaces test` | all pass |
| PDS typecheck + unit | `bun run --filter @gethaven/pds typecheck && bun run --filter @gethaven/pds test:unit` | exit 0 |
| Lint | `bun run lint` | exit 0 |

## Scope

**In scope**:
- `packages/spaces/src/encryption.ts`
- `packages/spaces/src/space-do.ts` (encryption state + decrypt call sites)
- `packages/spaces/src/routes.ts` (blob serving check only)
- `packages/pds/src/repo/blobs.ts` (staged cleanup after promotion)
- Tests under `packages/spaces/test/` and `packages/pds/test/`

**Out of scope**:
- Changing key management/KEM/JWK derivation.
- R2 lifecycle rules and deployment config.
- Any cross-account/multi-account Spaces features.

## Git workflow

Branch `advisor/021-spaces-encryption-and-staged-blobs`; commit per step; no
push/PR. If the schema/state change is larger than the steps below, STOP rather
than improvising a migration.

## Steps

### Step 1: Persist explicit encryption state per space

In `space-do.ts`, add a persistent space-level marker (e.g. meta/SQLite setting
`encryption_version`/`encrypted=1`) written when the space is created encrypted
or on first encrypted write; expose it in the DO methods that decrypt/read
(meta row already queried by routes). New spaces default to encrypted state if
creation flow creates keys/marks encryption today — confirm by tracing where
`encryptSpaceBytes` is called and set the marker at the same point.

**Verify**: Spaces typecheck exits 0.

### Step 2: Fail closed on plaintext once encrypted

- Add a parameter/option to `decryptSpaceBytes` (e.g. `allowPlaintext` default
  false when space is encrypted) and pass the space's encryption state from
  `space-do.ts` read paths. If the space is marked encrypted and bytes lack
  `CSE1`, throw `SpaceDecryptionFailed` (or a specific downgrade error).
- Keep reading legacy spaces (state unset/plaintext) working, and lazily
  re-encrypt legacy rows on next write if that path already exists; do not
  silently accept plaintext in a space with encryption enabled.
- In `routes.ts:1465` blob serving: reject/serve only when the space's blob
  encryption expectation matches metadata; if a space is encrypted and blob
  metadata lacks `encrypted === "1"`, fail closed (404/error matching existing
  pattern) rather than serving plaintext.
- Add tests: encrypted space rejects plaintext row; legacy unmarked space still
  readable; encrypted blob served, non-encrypted blob in encrypted space
  rejected.

**Verify**: `bun run --filter @gethaven/spaces test` → pass.

### Step 3: Delete staged plaintext after promotion

In `packages/pds/src/repo/blobs.ts`, after the staged→public copy completes
(where promotion is performed before commit apply), delete the staged key
best-effort (await `BLOBS.delete(stagedKey)`, ignore failure) so plaintext does
not remain for days. Ensure uploads that are never referenced still expire via
lifecycle (unchanged). Also if space blob encryption happens by copying to a
different prefix, delete the staged source after the encrypted destination write
succeeds; locate the actual promotion code and stop if the ordering differs from
the excerpt.

**Verify**: PDS tests pass; add/adjust test asserting staged key is deleted on
promotion (use existing R2 mock/bucket pattern in PDS blob tests).

## Test plan

- Spaces: extend encryption tests and space-do read tests; add downgrade
  rejection, legacy compatibility, blob metadata mismatch.
- PDS: extend blob promotion tests verifying staged deletion and public copy
  retained.

## Done criteria

- [ ] Typecheck/tests for spaces and pds exit 0
- [ ] No path returns raw bytes without check when space encryption marker set
- [ ] Staged object deleted after successful promotion
- [ ] New regression tests exist
- [ ] Only in-scope files changed

## STOP conditions

- There is no existing per-space persistent meta/state field to hold the marker
  and adding one requires schema migrations beyond this plan's small change —
  stop and report the exact schema needed.
- Existing deployed spaces are all marked encrypted while containing plaintext
  rows (legacy data would break) — do not enable fail-closed by default; stop
  and report migration needs.
- Promotion is performed outside `blobs.ts` (e.g. in DO) — stop instead of
  guessing where to delete.

## Maintenance notes

- Once all legacy data is migrated, consider removing the plaintext fallback
  entirely and requiring `CSE1` always.
- New blob/record serving paths must consult the encryption state; reviewer
  should check every decrypt call site in `space-do.ts` passes the marker.
