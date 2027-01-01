# 007 — Update reference/operator docs and add missing package READMEs

**Executor instructions:** Self-contained docs plan. Verify files against Current state; STOP if major restructures already occurred. Only edit documentation/READMEs and stale project plan docs in Scope. Base every fact on live code/manifests/template, not on old prose.

**Drift check:** No `.git` metadata available. Compare the cited docs/READMEs/manifests and route registrations (`packages/pds/src/index.ts`, `packages/pds/src/types.ts`, template `wrangler.jsonc`, CLI `src/cli/index.ts`) with Current state before editing.

## Status

- Priority: P2
- Effort: M
- Risk: LOW
- Depends on: 006 (command wording consistency); coordinate with 004 (multi-tenant guide) and 010 (admin dashboard page link)
- Category: Docs
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

The public documentation and READMEs contradict the implementation in ways that cause deployment failures and hide features:

- Environment variable and Wrangler reference omit multi-tenant/Spaces vars and bindings, show only the v1 `ACCOUNT` binding, claim the template has only four vars, and say ordinary updates need no migration changes—contradicting the actual template (four Durable Object bindings, migrations v1/v2/v3, `MULTI_TENANT`, `SPACES_ENABLED`) and the 0.19.0 upgrade requirement for extra exports/migrations/bindings.
- Endpoint reference marks implemented routes as proxied/unregistered and lists missing routes; `plans/todo/endpoint-implementation.md` is stale (5 MB upload limit vs 60 MB; app passwords/PLC/TOTP listed as TODO after being implemented).
- The only multi-tenant operations guide (`docs/src/content/docs/operate/multi-tenant.md`) is entirely Chinese on an English Starlight site, uses pnpm/corepack commands, and says did:web tenants, multi-tenant firehose aggregation, and per-tenant Spaces are unsupported—all implemented per code and `plans/in-progress/multi-tenant-pds.md`.
- `project/status.md` and `packages/pds/README.md` repeat stale exclusions; the PDS README manual-install snippets show only two exports and the `ACCOUNT` binding, missing the four exports/bindings/migrations needed by the current template; CLI reference omits newer commands.
- Generated template README omits many vars present in its own wrangler template.
- Published packages `@getcirrus/spaces` and `@getcirrus/space-conformance` have no package-root README (empty npm pages); root README package table omits spaces, space-conformance, upgrade-pds, and apps/check.
- Deploy checklist tells users a CAR export is a complete backup, but `sync.getRepo` only contains repository blocks, not R2 blobs (backup/restore tooling is plan 013; at minimum fix the misleading claim/link).

## Current state

- `docs/src/content/docs/reference/environment-variables.md` documents only old vars/bindings/secrets; omits `MULTI_TENANT`, `ADMIN_TOKEN`, `ACCOUNT_ENCRYPTION_KEY`, `TENANTS`, `SPACES_ENABLED`, `SPACES_KEM_KEY`, `SPACES_KEM_KEY_PUBLIC`, `SPACES`, `SPACES_INDEX`, `HANDLE_DOMAINS`, `BLOB_UPLOAD_LIMIT_BYTES`, `BLOB_QUOTA_BYTES`, `TOKEN_SCAN_UNTIL`, `RELAYS` (verify exact current list in `packages/pds/src/types.ts` `PDSEnv` and env validation in `src/index.ts`). Contains pnpm wrangler commands at lines ~54,115,123.
- `docs/src/content/docs/reference/wrangler-config.md` shows only `ACCOUNT` binding + `v1` migration; claims template has only four vars; line ~104 says "For ordinary updates of Cirrus, no migration changes are needed." Template `packages/create-pds/templates/pds-worker/wrangler.jsonc` actually has DO bindings `ACCOUNT`, `TENANTS`, `SPACES`, `SPACES_INDEX`; migrations `v1` Account, `v2` Space/SpaceIndex, `v3` TenantDirectory; R2 `BLOBS`; vars `PDS_HOSTNAME`, `DID`, `HANDLE`, `MULTI_TENANT`, `DATA_LOCATION`, commented `SPACES_ENABLED`; secrets list includes `AUTH_TOKEN`, `SIGNING_KEY`, `JWT_SECRET`, `PASSWORD_HASH`, `SPACES_KEM_KEY` and multi-tenant requires `ADMIN_TOKEN`, `ACCOUNT_ENCRYPTION_KEY`; observability enabled. Template `src/index.ts` exports default, `AccountDurableObject`, `TenantDirectoryDurableObject`, `SpaceDurableObject`, `SpaceIndexDurableObject`.
- `docs/src/content/docs/reference/endpoints.md`: marks `getAccountStatus` implemented (no such route); `createAccount`/`deleteAccount` marked proxied/not needed though routed (`index.ts:954-962`, `1080-1121`); `submitPlcOperation`, `updateHandle`, `getRecommendedDidCredentials` marked not registered though registered (`index.ts:918-943`); misses `getAccountInviteCodes`, TOTP routes (`index.ts:1135-1146`), `createReport`, `getFeed`, checkAccountStatus, etc. Verify actual registered routes by reading `index.ts` routes (`app.get/post/use` lines ~632-1531). `plans/todo/endpoint-implementation.md:35` says uploadBlob 5 MB (code/docs 60 MB); lines ~89-127/204-207 list app passwords/PLC/TOTP as TODO.
- `docs/src/content/docs/operate/multi-tenant.md` lines 1-60 entirely Chinese; says no did:web tenants, no multi-tenant firehose aggregation, no per-tenant Spaces; requires Node 22/pnpm/corepack; documents admin API with curl; section 7.2/8.3 state `/admin/accounts/create` and `/admin/accounts/migrate` are invite-token authorized without ADMIN_TOKEN (keep that fact!). Implementation/plan `plans/in-progress/multi-tenant-pds.md` says did:web tenants, multi-tenant firehose, per-tenant Spaces, invite directory, token index, full account deletion, TOTP/scoped app passwords implemented. `docs/src/content/docs/operate/multi-tenant.md` also omits Authorization on create/migrate examples intentionally.
- `docs/src/content/docs/project/status.md:30-31` says out of scope: did:web tenants, multi-account firehose fan-out, Spaces requiring tenant-aware infrastructure—stale. `packages/pds/README.md:15-18,670-673` repeats stale exclusions; `:56-79` manual install exports only default+AccountDurableObject with ACCOUNT+v1; CLI section `:89-305` omits status/dashboard/emit-identity/spaces commands registered in `packages/pds/src/cli/index.ts:27-42`.
- Template `packages/create-pds/templates/pds-worker/README.md` env table (~152-168) lists only `PDS_HOSTNAME`, `DID`, `HANDLE`, `SIGNING_KEY_PUBLIC` + 4 secrets; omits `MULTI_TENANT`, `DATA_LOCATION`, `SPACES_ENABLED`, `SPACES_KEM_KEY(_PUBLIC)`, `EMAIL`, `ADMIN_TOKEN`, `ACCOUNT_ENCRYPTION_KEY` as applicable from template wrangler. Template README mentions `npx upgrade-pds@latest` (bun project; consider bunx).
- `packages/spaces` and `packages/space-conformance`: published packages with no root README (`files` only dist/bin etc.). `README.md` root package table lines ~49-56 lists only pds, oauth-provider, create-pds—omits spaces, space-conformance, upgrade-pds, apps/check. `docs/src/content/docs/operate/monitor.md:6` does not mention check.cirrus.earth (verifier docs plan 014).
- `docs/src/content/docs/operate/deploy-checklist.md:59-65` claims signing key is the only non-recoverable state and everything else can be reconstructed from CAR export `sync.getRepo`; blobs are separate R2 objects and not in CAR. Backup CLI plan 013 adds tooling; fix wording now to say CAR covers repo only, blobs separate.
- Mixed stale commands in docs/templates also addressed by plan 006; coordinate to avoid duplicate/contradictory edits. Historical changelogs can mention pnpm.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build (for link/type sanity if needed) | `bun run build` |
| Docs site build/check | inspect `docs/package.json` scripts and run its build/check (e.g. `bun run --filter ...` or `cd docs && bun run build`) |
| Grep for stale terms | `grep -rn "pnpm\|5 MB\|getAccountStatus\|no migration changes" docs/src/content packages/*/README.md README.md` |

## Scope

In scope:
- `docs/src/content/docs/reference/{environment-variables,wrangler-config,endpoints}.md`
- `docs/src/content/docs/operate/{multi-tenant,deploy-checklist}.md`
- `docs/src/content/docs/project/status.md`
- `packages/pds/README.md`
- `packages/create-pds/templates/pds-worker/README.md` (and template comment/README command fixes coordinated with 006)
- Root `README.md` package table
- New `packages/spaces/README.md` and `packages/space-conformance/README.md`
- `plans/todo/endpoint-implementation.md` (mark stale/update implemented status; do not delete project history)
- Possibly docs sidebar for new pages in other plans belongs to those plans; don't add broken links to pages not created yet (e.g. admin dashboard/check docs if 010/014 not landed; you may add them in 010/014).

Out of scope:
- Rewriting whole docs site or translating other English pages (only multi-tenant guide is Chinese)
- Implementing backup CLI (plan 013) or admin dashboard (010)
- Dependency changes (008)
- Source behavior changes (unless docs reveal a trivial typo in template comment only)

## Git workflow

If git exists, branch `advisor/007-reference-docs-and-readmes`; do not push/PR. No `.git` here.

## Steps

### 1. Environment variables reference

Open `packages/pds/src/types.ts` (`PDSEnv`) and env validation in `index.ts`; update `environment-variables.md` to document every required/optional var, secret, DO/R2 binding with accurate requirements:
- Single-user required: `DID`, `HANDLE`, `PDS_HOSTNAME`, `AUTH_TOKEN`, `SIGNING_KEY`, `SIGNING_KEY_PUBLIC`, `JWT_SECRET`, `PASSWORD_HASH`; optional `EMAIL`, `INITIAL_ACTIVE`, `DATA_LOCATION`, `BLOBS`, `RELAYS`, blob limit/quota, `HANDLE_DOMAINS`, `TOKEN_SCAN_UNTIL` as applicable.
- Multi-tenant: `MULTI_TENANT=true`, `ADMIN_TOKEN` (>=32), `ACCOUNT_ENCRYPTION_KEY` (>=32), `TENANTS` binding; `DATA_LOCATION`/jurisdiction notes; secrets per-tenant encrypted.
- Spaces: `SPACES_ENABLED`, `SPACES_KEM_KEY`, `SPACES_KEM_KEY_PUBLIC`, `SPACES`, `SPACES_INDEX`.
- Replace pnpm wrangler commands with `bunx wrangler ...`/bun equivalents consistent with plan 006.

**Verify:** cross-check every `PDSEnv` field/key against doc headings; no missing field; grep pnpm in this file returns none.

### 2. Wrangler configuration reference

Rewrite sample config to match the actual template (`packages/create-pds/templates/pds-worker/wrangler.jsonc`): all four DO bindings/classes, migrations v1/v2/v3, R2 `BLOBS`, vars, secrets/compatibility notes, observability. Update "template has only 4 vars" statement and replace "no migration changes needed" with accurate upgrade guidance: additive bindings/migrations/exports may be required (e.g. 0.19.0 added v2 Spaces + exports; v3 tenant directory for multi-tenant); check `plans/in-progress/upgrade-cli.md` and template diff for specifics; recommend comparing `wrangler.jsonc` with template and running `bunx upgrade-pds@latest` / reviewing `.cirrus/UPGRADE.md` as actually implemented (verify current version docs). Keep concise, link template path.

**Verify:** compare YAML/JSONC snippet bindings/migrations/exports with template; no "no migration changes needed" left.

### 3. Endpoint reference

Read route registrations in `packages/pds/src/index.ts` (and handlers in `src/xrpc/*`) and update `endpoints.md` table:
- `createAccount` implemented (single-user 501; multi-tenant invite flow), `deleteAccount` implemented, `getAccountStatus` not routed if truly absent (mark not implemented; `checkAccountStatus` is separate), identity `submitPlcOperation`/`updateHandle`/`getRecommendedDidCredentials`/`requestPlcOperationSignature`/`signPlcOperation` implemented, `getMigrationToken`, `getAccountInviteCodes`, TOTP setup/enable/disable/status, checkAccountStatus, activate/deactivate, resetMigration, service auth, email routes, preferences, ageassurance stub, experimental emitIdentityEvent/getFirehoseStatus, passkey routes, Spaces/memberspace routes (if documented), `getFeed`/`createReport` special proxy, sync routes, OAuth routes. Keep table readable; mark non-standard routes clearly (Cirrus-specific vs official atproto). If the table is long, group by namespace and add an explicit note of source of truth.
- Update `plans/todo/endpoint-implementation.md`: correct 60 MB upload limit, mark implemented items (app passwords, PLC identity, TOTP, etc.) done or move/archive pointer, and add a note that endpoint docs table should be checked against `index.ts`. Do not delete historical sections unless clearly obsolete; prefer status annotations.

**Verify:** grep implemented route paths from `index.ts` and confirm each appears/accounted for in `endpoints.md`; no duplicate contradictory "implemented" vs "proxied" claims.

### 4. Translate/update multi-tenant guide and status pages

Rewrite `docs/src/content/docs/operate/multi-tenant.md` in English (same Starlight structure, preserve operational details and safety notes) with current implementation:
- Capabilities: did:plc + did:web tenants, invite-managed onboarding, DNS TXT verification, multi-tenant firehose aggregation, per-tenant Spaces when enabled, TOTP/scoped app passwords, full account deletion, token index, AES-GCM sealed configs.
- Commands: bun/bunx (not pnpm/corepack); environment prerequisites accurate.
- Admin API/curl workflows updated to bun-compatible shell (`$ADMIN_TOKEN`) and preserve intentional invite-only authorization of `/admin/accounts/create` and `/admin/accounts/migrate` (explicitly note no `ADMIN_TOKEN` header required/used there; explains why).
- Remove stale "not supported" claims; list remaining real limits (experimental mode, invite-only, key management/secrets, data location, R2, etc.). If plan 004 changes standard createAccount DNS verification, reflect it (coordinate or state verification requirement consistent with implemented route; if 004 not yet merged, describe DNS verification flow for admin/standard as appropriate—inspect live code).
- Add link to admin dashboard docs only if plan 010 page exists; otherwise note future console without broken link.

Update `docs/src/content/docs/project/status.md` and root/PDS README stale exclusions to match implemented features; keep honest alpha/experimental labels and known limitations (Spaces access control/no encryption at rest; single-user default). Do not claim unimplemented features (e.g. dashboard UI until 010 lands; backup CLI until 013).

**Verify:** file is English; grep `did:web\|firehose\|Spaces` statements align with implementation/plan; grep pnpm/corepack returns none in this file.

### 5. PDS README and template README

`packages/pds/README.md`:
- Replace manual installation entry/wrangler snippets with current template's exports (all four DO classes), bindings, migrations v1/v2/v3, vars/secrets, or clearly link to `packages/create-pds/templates/pds-worker/` as canonical. Ensure manual users won't deploy broken config.
- Update CLI reference to include registered commands from `src/cli/index.ts` (init, secret, passkey, app-password, migrate, migrate-token, identity, rotation-keys, activate, deactivate, status, emit-identity, dashboard, spaces; add new ones from plans 011/012 later only if implemented—don't document nonexistent commands yet). Explain each briefly with `--help` pointer.
- Fix Limitations section stale "single-user only/no account creation/no email/no moderation" claims; distinguish default single-user vs experimental multi-tenant/admin invite provisioning; mention Spaces beta when enabled.
- Remove stale pnpm commands if any.

Template `packages/create-pds/templates/pds-worker/README.md`:
- Expand variables/secrets/bindings table to match its wrangler.jsonc: public vars (`PDS_HOSTNAME`, `DID`, `HANDLE`, `MULTI_TENANT`, `DATA_LOCATION`, commented `SPACES_ENABLED`, etc.), secrets (`AUTH_TOKEN`, `SIGNING_KEY`, `JWT_SECRET`, `PASSWORD_HASH`, `EMAIL?`, `ADMIN_TOKEN`, `ACCOUNT_ENCRYPTION_KEY`, `SPACES_KEM_KEY`), bindings (`ACCOUNT`, `TENANTS`, `SPACES`, `SPACES_INDEX`, `BLOBS` conditional). Clarify Spaces requires extra class exports/migrations already in template and `SPACES_KEM_KEY`/public var when enabled? Check how template/env sets KEM public; don't invent. Use `bunx upgrade-pds@latest` if command valid for package manager (verify package bin/usage in packages/upgrade-pds/README).

**Verify:** table matches template wrangler keys and env validation; no contradiction; manual install instructions reference all exports/migrations.

### 6. Root README and package READMEs

- Root `README.md` package table add `@getcirrus/spaces`, `@getcirrus/space-conformance`, `upgrade-pds`, and mention `apps/check` verifier (`check.cirrus.earth`) with one-line descriptions/links (verifier docs detail in plan 014; link to its source or hosted URL carefully).
- Add `packages/spaces/README.md`: what it is (Spaces engine on Durable Objects, beta/alpha caveats access-control only no confidentiality-at-rest/no multi-account if accurate), install (`bun add @getcirrus/spaces`), public exports (read `src/index.ts`), host contract/config essentials, links to docs (`docs/.../spaces.md` or `guides/spaces.md` — verify existing path) and space-conformance, development/test commands. Keep concise; no huge inline API dump.
- Add `packages/space-conformance/README.md`: what it verifies, install/CLI usage (`bunx @getcirrus/space-conformance` or exact bin from package.json), options/exit codes from source/CLI, programmatic exports if any, link to space-conformance-matrix/docs. Inspect `package.json` bin/exports and source before documenting.
- Optionally update `packages/space-conformance/package.json` `files` to include README? npm usually includes README automatically even if files only lists dist/lexicons; verify npm behavior—README is always included, but adding `"README.md"` to files is harmless if desired. Same for spaces. Do not change package contents unnecessarily.

**Verify:** markdown links resolve to existing files/URLs; package READMEs mention actual exports/bins verified by reading source/package.json.

### 7. Fix deploy-checklist backup claim

In `docs/src/content/docs/operate/deploy-checklist.md:59-65`, change wording: `sync.getRepo` CAR backs up repository data/blocks only; blobs (images/video) live in R2 and require separate backup/export; signing key and secrets are non-recoverable. If plan 013 implemented `pds backup`, link to its docs; otherwise state current manual limitation honestly (e.g. export blobs separately via sync.getBlob/listBlobs) and link to the future/backup docs only if exists. Do not promise full backup from CAR.

**Verify:** no sentence claiming CAR export is complete backup; accurate distinction repo vs blobs/signing key.

### 8. Docs build verification

Run docs site build/check using its package scripts (inspect `docs/package.json`; typically `bun run --filter @getcirrus/docs build`? Package name may differ; run in `docs` with its installed deps). If docs deps missing and `bun install` at root installs workspace docs (workspaces include docs), run `bun install` / `bun run --filter ... build`. If Astro build requires network/unsupported locally, run any available `astro check`/markdown link checks and report limitation. Ensure no broken internal links/Astro errors from edited files.

## Test plan

Documentation verification:
- Grep checks for stale terms in edited files: `pnpm`, `5 MB`, `no migration changes`, `single-user only`, wrong endpoints; hits only where intentionally historical/explained.
- Cross-check env list programmatically against `PDSEnv` keys (`src/types.ts`); check template wrangler bindings/migrations match wrangler docs and READMEs.
- Endpoint list cross-checked against `index.ts` routes.
- Docs build passes (or explain environment limitation).

## Done criteria

- [ ] Environment variables and Wrangler reference reflect current `PDSEnv`, full template bindings/migrations/exports, accurate upgrade guidance.
- [ ] Endpoint reference matches registered routes (including new auth/identity/TOTP/Spaces proxy routes) and stale endpoint plan updated/corrected.
- [ ] Multi-tenant guide is English, bun-based, capability/limits accurate, preserves invite-only create/migrate auth explanation and DNS verification details.
- [ ] Status page, PDS README, template README, root README updated; stale exclusion claims removed.
- [ ] Published `spaces` and `space-conformance` packages have useful READMEs with verified usage.
- [ ] Deploy checklist no longer says CAR is a full backup; repo vs blobs/signing key clarified.
- [ ] Docs build/check passes or limitation reported; no broken links or nonexistent commands documented.

## STOP conditions

- Target docs have been restructured/moved or rewritten beyond recognition; report to reconcile instead of overwriting.
- Actual env/route/template facts contradict multiple sections in ways requiring product decisions (e.g. feature claimed but not implemented); report findings rather than documenting unverified behavior.
- Docs dependency installation/build fails due environment/network; complete verification that can be static and report.
- Plan 004/010/013 not landed and docs would need to describe their behavior; document only live behavior and leave TODO notes clearly marked rather than inventing commands/endpoints.

## Maintenance notes

- Keep `PDSEnv`/template wrangler/route registrations as the sources of truth; update docs in the same PR as env/route/template changes.
- Avoid volatile command/test counts in READMEs; link to canonical files/help.
- Coordinate multi-tenant guide updates with future admin CLI/dashboard plans (010/012) so new commands/references stay consistent.
