# 013 — Add blob-inclusive backup and restore CLI

**Executor instructions:** Self-contained feature plan. Verify live sync/import/blob APIs and CLI structure match Current state; STOP if changed. Only edit files in Scope. Do not weaken authentication; backup/restore must verify integrity and handle errors without corrupting a live repository.

**Drift check:** No `.git` metadata available; compare `xrpc/sync.ts` getRepo/getBlob/listBlobs, `xrpc/repo.ts` importRepo/uploadBlob/listMissingBlobs, `cli/index.ts`/`cli/utils/pds-client.ts`, `operate/deploy-checklist.md`, and migration CLI commands with Current state.

## Status

- Priority: P2
- Effort: M
- Risk: MED (large data, disk usage, restore semantics/idempotency, secrets excluded)
- Depends on: 001 (tests/CI); coordinate with 007 deploy checklist wording
- Category: Direction — data sovereignty / operations
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

Cirrus promises personal data sovereignty, and deploy docs tell operators a CAR export is a full backup. In reality `com.atproto.sync.getRepo` returns only repository blocks; blobs (images/video) live in R2 and are fetched separately via `sync.listBlobs` + `sync.getBlob`. There is no backup/restore CLI or plan; losing a deployment currently requires migrating from a still-running source PDS. Users following the checklist can end up with a backup missing all media.

This plan adds a manual CLI backup/restore (repo CAR + blobs + manifest with verification) and corrects docs; optional scheduled R2 snapshots are noted as follow-up.

## Current state

- `packages/pds/src/xrpc/sync.ts`:
  - `getRepo` (lines ~29-68) validates `did` and returns CAR from AccountDO repo blocks (no blobs).
  - `listBlobs` (~204-276) lists blob CIDs (paginated, excludes staged/space namespaces via delimiter? inspect exact endpoint response shape `{cids, cursor}`), requires `did === env.DID` and readable account.
  - `getBlob` (~349-437) validates CID, reads R2 blob, serves with content-type/safe headers. Public read route.
  - `getRecord/getBlocks/getLatestCommit/getRepoStatus` also available.
- `packages/pds/src/xrpc/repo.ts`:
  - `importRepo` (~803+) requires auth + `requireAccountScope(c,"repo","manage",{allowAppPassword...})`, accepts CAR body, validates root/blocks, imports repo blocks, tracks imported blobs; used for migration/account import. Check exact request format/status and whether repo must be empty/deactivated/activated; migration flow may require `activateAccount`, `listMissingBlobs`, uploading blobs via `uploadBlob`, etc. Read `plans/in-progress/migration-wizard.md`/`complete/migration-wizard.md` and `cli/commands/migrate.ts` for existing export/import helper logic and blob transfer (source→target migration likely already has logic to copy blobs! Inspect `cli` migration commands/utils to reuse).
  - `uploadBlob` (~689+) auth + blob mime scope checks; accepts raw bytes with content-type, stores staged blob, returns blob ref (CID); `listMissingBlobs` (~897+) requires account scope repo read allow app password? returns missing blob refs for repo.
- CLI `packages/pds/src/cli/index.ts` commands include init, secret, passkey, app-password, migrate, migrate-token, identity, rotation-keys, activate, deactivate, status, emit-identity, dashboard, spaces. Client `cli/utils/pds-client.ts` has getRepo/listBlobs/getBlob (and likely uploadBlob/importRepo for migrate); inspect all methods and migration helpers; reuse existing authenticated fetch/session patterns.
- Docs `operate/deploy-checklist.md:59-65` claims CAR export is complete backup ("Everything else can be reconstructed from a CAR export") and gives curl `sync.getRepo?did=... > backup.car`. Needs fix even if CLI deferred (`sync.getRepo` excludes blobs; signing key/secrets are non-recoverable).
- Existing tests for sync/getRepo/getBlob/importRepo/migration: `packages/pds/test/blobs.test.ts`, `migration.test.ts`, `storage.test.ts`, `blob-ref-normalization.test.ts`, e2e export tests (`packages/pds/e2e/export.e2e.ts`), CLI tests. Use these patterns.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build PDS | `bun run --filter @getcirrus/pds build` |
| Unit tests | `bun run --filter @getcirrus/pds test:unit` |
| CLI tests | `bun run --filter @getcirrus/pds test:cli` |
| e2e | `bun run --filter @getcirrus/pds test:e2e` |

## Scope

In scope:
- New backup/restore CLI commands in `packages/pds/src/cli/commands/` + registration
- Client helpers in `cli/utils/pds-client.ts` (or new backup util) reusing existing repo/blob APIs
- Optional small server endpoint? Prefer existing sync/repo endpoints; only add if restore requires missing capability, minimal and scoped.
- Tests (CLI/unit/e2e) and docs (`operate/backup-restore.md` new or guide; update deploy-checklist, PDS README CLI reference, template README as appropriate)
- Coordinate deploy-checklist wording with 007 (if 007 already fixed claim, link to this CLI once implemented)

Out of scope:
- Encrypted backups/key management beyond excluding secrets and documenting
- Automatic scheduled R2 snapshots/Cron (follow-up direction, document design note in plan 015)
- Full PDS deployment provisioning/restore of R2 bindings/config (restore consumes existing target PDS)
- Multi-tenant all-tenant backup orchestration (could iterate admin accounts later; v1 single-account/self backup using auth; mention limitation)
- Deduplicating blobs/storage compaction

## Git workflow

If git exists, branch `advisor/013-blob-backup-restore`; do not push/PR. No `.git` here.

## Steps

### 1. Define backup format and manifest

Design a simple directory or tar-free folder format produced by `pds backup`:
```
backup-<handle-or-did>-<timestamp>/
  manifest.json
  repo.car
  blobs/<cid>            (raw blob bytes, or `<cid>.bin` with manifest content type)
```
Manifest fields: `formatVersion: 1`, `createdAt`, `did`, `handle`, `pdsHostname`, `repo` `{sha256, bytes, head?, rev?}` (fetch via getRepoStatus/getLatestCommit to record head/rev, verify CAR root maybe), `blobs`: array of `{cid, size, sha256, contentType?}` (contentType can be inferred from blob bytes on upload? `getBlob` response header content-type; record it to preserve MIME), `excluded`: note secrets/signing key not included, `source` metadata. No secrets (never include signing keys, JWT secret, password hash, admin token; JWT/session token not needed for public sync/blob reads? Sync reads are public and require no auth for single-user/multi-tenant resolved did; verify read auth requirements—if getBlob/getRepo public, backup can work with just PDS URL+DID; restore requires auth (session/static/app password with repo manage/blob scopes + upload/import permissions). If backup needs login for anything, never persist token. Blob fetch: listBlobs pagination may omit staged/space namespaces; backup covers repo blobs; document limitation for Space blobs? Sync listBlobs delimiter hides staged/space namespaces by design; note that Space data/other DO data is not covered by sync backup (check Spaces/pds state; avoid overclaiming). Include what is covered honestly in docs. Could optionally document manual DO/export for Spaces not included.
```
- File naming CID may contain safe base32/base58 characters; verify CID format `isValidBlobCid` used server-side and sanitize when writing paths (reject/encode unexpected CID chars to prevent path traversal from malicious server). Use `join(backupDir, "blobs", encodeURIComponent(cid))` or validate CID regex before file path; manifest maps exact cid.
- Write atomically: create temp dir, write files, compute sha256/size, then rename/finalize; avoid partial backup looking complete. Support `--out <dir>` (create new unique dir or require empty), `--did`/handle or auto account identity from args/auth (CLI conventions; backup public reads need did/handle query param; resolve via identity if needed; inspect existing CLI how it chooses account/PDS URL).
- Progress/errors: for large blobs stream downloads to files rather than buffering all in memory if feasible (Cloudflare/Node fetch body streaming to disk using node:fs? CLI runs Node/Bun; check package runtime—CLI uses Node APIs like fs in secrets/init, so streaming via `Readable.fromWeb`/file streams or arrayBuffer per blob with size limits). At minimum process blobs sequentially with bounded memory; handle network errors/timeouts/retries with clear message; leave temp dir cleanup/mark incomplete on failure. Verify downloaded bytes size/sha256 against manifest/headers; abort on mismatch.
- `pds backup` options: `--url` (PDS base), `--did` (required or derive from existing config), `--out`, maybe `--include-repo-only`? Keep default full repo+blobs; `--json` summary? Document.

### 2. Implement `pds backup`

Add CLI command group or top-level `pds backup --out <dir> [--did ...] [--pds ...]`:
1. Determine PDS origin and DID (reuse CLI resolver conventions; if multi-tenant, include did query param on sync calls—sync routes use `did` query; middleware resolves tenant).
2. Fetch repo status/commit metadata and CAR (`getRepo` with did param), stream/save `repo.car`, compute sha256/size; validate CAR non-empty/parseable root? Could verify CAR with `@atproto/repo` `readCarWithRoot` (available in pds deps) to check valid root/block and record root CID in manifest; do not require head/rev match beyond recorded metadata.
3. List blobs via paginated `listBlobs` (`cursor` loop; guard infinite loops, cap/error on repeated cursor); for each CID fetch `getBlob`, save to blobs path, compute sha256/size, record contentType from response header, verify against expected CID? Server validates CID; optionally verify CID of content via `create(CODEC_RAW, bytes)` for raw blobs? Blob CID is raw codec; verify if practical with @atcute/cid (check existing blob validation tests) or sha256/size sufficient manifest check; computed sha256 covers integrity in manifest.
4. Write manifest last/atomically; print summary (repo bytes/head, blob count, total size, output path) and note signing key/secrets not included.
5. Test with e2e/unit worker fixture: create repo with records + upload blobs, run backup against worker HTTP/test server (or mock fetch), verify files/manifest/hashes; failure case (blob fetch error → temp incomplete not final, non-zero exit); path traversal CID rejected.

### 3. Implement `pds restore`

`pds restore --from <dir> --url <pds> [--did ...] [--token ...]` (auth conventions matching CLI; restore needs authenticated write access: static token, session login, or app password with scopes repo manage/import + blob writes; inspect `importRepo` auth/scope and `uploadBlob` required scope, migration flow). Steps:
1. Read/validate manifest format/version and files (repo.car exists, sha256/size match; every blob file exists, sha256/size match, CIDs safe/valid). Refuse to run if verification fails; report exact mismatches.
2. Check target PDS DID matches manifest DID (and hostname warning/override? account identity must match; abort on mismatch unless explicit force documented—avoid forcing wrong DID). Restore should target an account initialized with same DID (signing key must be configured by operator before/after; note restore does not restore signing key/secrets and target must be configured with original signing key to produce valid commits? ImportRepo imports signed repo blocks; account signing key needed for future writes—document that operator must configure same signing key/DID/handle and wrangler env; restore doesn't fix identity).
3. Import repo CAR via existing `com.atproto.repo.importRepo` using client method (check request format/content-type, auth token, required scopes; ensure account active/deactivated state as import expects; follow existing migration/import CLI logic or test setup for importRepo). Then upload blobs: use `uploadBlob` for each blob (MIME from manifest, raw bytes) ensuring resulting CID matches manifest CID (server returns blob ref; verify; note staging/blob quota limits/env caps—large backups may hit `BLOB_QUOTA_BYTES`/upload limit; document and fail with server error). Order: inspect whether importRepo tracks expected blobs from repo and `listMissingBlobs` can guide uploading only missing; upload all or missing blobs and verify via `listMissingBlobs` returns empty. Then verify repo via getRepoStatus/getLatestCommit/getRepo and sync.getRecord/lists? At minimum compare head/rev or root CID in manifest; report success.
4. Handle partial failure idempotency: if repo import succeeded but blob upload failed, allow rerun? importRepo may reject non-empty repo or resetMigration required; inspect existing migration/import semantics. Design restore to be safe: verify/check target state (empty/uninitialized or same repo) before mutating; if importRepo failures leave state, report clear recovery instructions (`activate`/`resetMigration` as needed) and avoid wiping live account automatically. For v1, document restore expects target account repo empty/freshly configured; abort if target has existing records unless `--force`? Data-loss risk: do not auto-wipe; require explicit `--replace` if supported and verify. Safer default fail if target repo non-empty/head differs.
5. Manifest output/summary, non-zero exit on any failure, never print auth tokens.

### 4. Docs

Add `docs/src/content/docs/operate/backup-restore.md` (or guide; add sidebar entry) covering:
- What is backed up: repo CAR (records/commits) + repo blobs/manifest hashes; what is NOT: signing key, secrets/env, Durable Object internal state (sessions, invites, preferences? preferences are repo records? account email/sessions/TOTP/Spaces data/token index — verify what lives outside repo), R2 config. Emphasize signing key/secrets are non-recoverable and must be backed up separately in a secret manager; restoring requires re-provisioning worker/env with same DID/signing key/handle then restoring repo/blobs.
- Commands/examples `pds backup`, `pds restore`, verification output, size/time considerations, auth requirements/scopes, failure recovery.
- Update `operate/deploy-checklist.md` to remove "CAR is full backup" claim and link here; coordinate with 007 (if not merged, make the wording change now).
- Update PDS README CLI reference with backup/restore (coordinate 007); template README maybe link.
- Note limitations (single account, Spaces/multi-tenant all-account export not included, optional scheduled snapshots future; use `sync.getRepo`/blobs APIs version compatibility).
- Note LFS/large blob limits/quota env.

### 5. Tests

Use existing PDS e2e/export and CLI test infrastructure:
- Backup unit/CLI tests with mocked HTTP server or real worker fixture: repo + one/two blobs returns valid manifest/files; hash/size/content correct; pagination of listBlobs (mock cursor pages) works; error on blob download failure doesn't leave finalized backup dir; path traversal/invalid CID rejected; repo-only empty blobs works.
- Restore tests: fixtures with backup dir; mock/real target worker endpoint verifies importRepo body receives CAR and uploadBlob receives correct bytes/content type in order; missing blob file or hash mismatch aborts before any upload; target DID mismatch aborts; server error exits non-zero; successful restore results in listMissingBlobs empty / head matches manifest (integration if feasible with Hono worker fetch).
- Ensure existing migration/blob/CLI tests remain green.
- If CLI tests use spawned process mock server, follow existing test helpers; avoid huge binary fixtures (small bytes).

### 6. Format/build/test

Run PDS build, CLI/unit/e2e tests, typecheck/lint/format; docs build if docs touched.

## Test plan

Cover end-to-end backup→restore roundtrip in a test worker/temp filesystem if harness permits (create account/upload blob via API, backup, wipe/target fresh DO?), otherwise test backup and restore components independently with fixtures and validate headers/paths/verification. Include corruption/abort tests and path safety.

## Done criteria

- [ ] `pds backup` saves repo CAR + all listed blobs + manifest (hashes/sizes/metadata) with streaming/bounded memory, validation, atomic output, safe filenames, clear summary; errors leave no valid-looking partial backup.
- [ ] `pds restore` verifies manifest/files before mutating target, checks DID match, imports repo via existing API, uploads/verifies blobs and missing-blob check, reports head/rev, handles failures safely without logging tokens/auto-wiping live data.
- [ ] Docs explain exact coverage/exclusions (blobs vs repo vs secrets/DO state), commands, restore prerequisites, and fix deploy-checklist CAR claim; README CLI reference updated.
- [ ] Tests cover backup content/verification/pagination/path safety/error handling and restore validation/requests/error cases (+ roundtrip if feasible).
- [ ] Build/tests/typecheck/lint/format pass.

## STOP conditions

- Existing importRepo/migration flow cannot accept a repo CAR on an empty/normal target without additional server changes, or blob upload quota/repo state requirements make restore impossible via public APIs; report exact API gap and propose minimal server change before expanding scope.
- Backup cannot fetch blobs without auth for some mode, requiring a decision on credential handling/flag; implement with env/flag token without persisting, document.
- Blob size/streaming in CLI environment (Node/Bun/Workers) cannot use desired fs streaming APIs; implement sequential arrayBuffer with clear memory limits/notes and report.
- Live APIs differ materially from Current state; reconcile first.

## Maintenance notes

- Backup format versioned (`formatVersion`); future format changes must keep restore backward compatibility or migration path. If Spaces/DO-internal export is added to backup, bump version and document.
- Keep manifest integrity checks mandatory; never restore unverified files. Store signing keys/secrets separately from backups.
- Watch sync API changes (listBlobs filters staged/space namespaces) so backup docs/coverage remain accurate.
- Optional next steps: scheduled R2 snapshots via Worker Cron/R2, encrypt backups client-side, multi-tenant admin all-tenant backup orchestration.
