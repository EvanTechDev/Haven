# 006 — Fix contributor, agent, and command documentation

**Executor instructions:** Self-contained docs/scripts plan. Verify target files against Current state; STOP if files are missing/restructured. You may edit documentation, `AGENTS.md`/`CLAUDE.md`, `package.json` scripts, and template comments in Scope. Do not change runtime source code except adding a missing dev script to `packages/pds/package.json`.

**Drift check:** No `.git` metadata available; compare live contributors docs, `AGENTS.md`, `CLAUDE.md`, root/package manifests, and referenced docs lines with Current state. Do not blindly replace text that has already been fixed.

## Status

- Priority: P2
- Effort: S–M
- Risk: LOW
- Depends on: 001 (documents actual new commands)
- Category: Docs / DX
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

Contributor and agent documentation is materially wrong: it calls a bun workspace a pnpm workspace, tells contributors to run a nonexistent `bun run dev` in `packages/pds`, claims `bun run check` runs typechecker+lint (it runs publint/attw), references Prettier and `.prettierrc` (formatting is `bun fmt` with `bunfig.toml`), uses `pnpm changeset`, and leaves many operator docs/templates with `pnpm` commands. `AGENTS.md` and `CLAUDE.md` are duplicate 13 KB files that already diverged from reality: wrong plan paths, missing packages, stale test counts, contradictory required/optional env vars, wrong session lifetime (60 vs actual 120 min), and omitted multi-tenant/Spaces env vars. Agents following them run wrong commands and mis-scope work.

## Current state

- `docs/src/content/docs/project/contributing.md`
  - line ~10: "The repository is a pnpm workspace:"
  - layout section omits `packages/spaces`, `packages/space-conformance`, `packages/space-conformance-matrix`, `packages/upgrade-pds`, `apps/check`, `docs`.
  - lines ~51-52: `cd packages/pds && bun run dev` — `packages/pds/package.json` has no `dev` script (scripts: build, test, test:unit, test:cli, test:e2e, check).
  - lines ~88-100: says `bun run check` "runs the type-checker and lint on every package"; format section says `pnpm format` and "Prettier with tab indentation. Configured in `.prettierrc`" (none exists; root `bunfig.toml` configures `bun fmt`).
  - line ~136: `pnpm changeset` (root has no changeset script; use `bunx changeset` per package manager bun@1.5.0).
- `AGENTS.md` and `CLAUDE.md` are two separate byte-identical 13220-byte files in this snapshot. Wrong plan paths (`plans/todo/oauth-provider.md`, `plans/todo/migration-wizard.md`; actual files under `plans/complete/`); missing packages; claims `bun run check` does typecheck/lint and package `bun run dev` exists; line ~180 stale counts "170 unit tests across 13 test files, 31 CLI tests across 3 test files" (actual pds alone has 32 non-cli test files, many more tests); env section calls `JWT_SECRET`/`PASSWORD_HASH` optional while later says required; says 60-minute access tokens (actual 120 in `packages/pds/src/session.ts:16`); omits `MULTI_TENANT`, `ADMIN_TOKEN`, `ACCOUNT_ENCRYPTION_KEY`, Spaces vars/bindings.
- Mixed pnpm commands exist in:
  - `docs/src/content/docs/reference/environment-variables.md:54,115,123`
  - `docs/src/content/docs/operate/secrets.md:36,85`
  - `docs/src/content/docs/operate/deploy-checklist.md:14`
  - `docs/src/content/docs/guides/update.md:89,99,101`
  - `docs/src/content/docs/operate/multi-tenant.md` (many pnpm/corepack commands; whole page handled by plan 007—coordinate)
  - `packages/create-pds/templates/pds-worker/wrangler.jsonc:3` (`pnpm pds init`)
  - `packages/create-pds/templates/pds-worker/env.example:2`
  - `packages/space-conformance-matrix/README.md:89` (also references nonexistent `pnpm-workspace.yaml`; trustedDependencies is in root package.json; may be handled in 007/008)
- Root `package.json` scripts: `check`/`test`/`build` filtered; `format` = `bun fmt packages demos apps docs`; `format:check`; `lint` = `bun lint packages demos apps`; `typecheck` (updated by 001); `knip`. `packageManager`: `bun@1.5.0`.
- `packages/pds/package.json` lacks `dev`; sibling packages `oauth-provider`/`spaces` use `"dev": "tsdown --watch"`.
- Root `.prettierrc` does not exist; formatting uses `bunfig.toml` (tabs).

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build | `bun run build` |
| Package checks | `bun run check` |
| Typecheck (after 001) | `bun run typecheck` |
| Lint | `bun run lint` |
| Format | `bun run format` / `bun run format:check` |
| Tests | `bun run test` |
| Changeset | `bunx changeset` |

## Scope

In scope:
- `docs/src/content/docs/project/contributing.md`
- `AGENTS.md`, `CLAUDE.md` (dedupe / single source; symlink or pointer)
- pnpm→bun command fixes in the specific docs/templates listed above (except the full multi-tenant guide rewrite; coordinate/edit commands there only if 007 not running, otherwise leave a note in plan 007—prefer include simple command fixes if safe)
- `packages/pds/package.json` add `"dev": "tsdown --watch"` (verify build tool exists in that package; mirror oauth-provider's script)
- `packages/space-conformance-matrix/README.md` for bun/trustedDependencies correction
- Any small docs test/script if you add link checks (optional)

Out of scope:
- Full reference docs rewrite, READMEs, endpoint/env/wrangler tables (plan 007)
- Dependency upgrades (008)
- Runtime/application code changes
- Rewriting plan files under `plans/` (except if a stale path is referenced in docs; update docs to real path)

## Git workflow

If git exists, branch `advisor/006-contributor-and-agent-docs`; do not push/PR. No `.git` here.

## Steps

### 1. Fix `contributing.md`

Rewrite the incorrect sections to match reality:
- "bun workspaces monorepo" (not pnpm); include all packages/apps/docs in layout table/list with one-line descriptions (pds, oauth-provider, create-pds, upgrade-pds, spaces, space-conformance, space-conformance-matrix, apps/check, docs, demos/pds).
- Setup/run: `bun install`, `bun run build`, `bun run test`, `bun run check`, `bun run typecheck`, `bun run lint`, `bun run format`/`format:check`.
- Dev workflow: use `bun run --filter @getcirrus/pds dev` or package `bun run --filter`/`cd packages/pds && bun run dev` now that script exists (add script in Step 4); note `dev` is tsdown watch (and if local Worker dev is desired, document actual command from demos/wrangler rather than inventing one). Inspect `demos/pds` and `packages/pds` to give a correct local Worker command if one exists; otherwise state it clearly.
- Replace "Type-check and lint" false description: `bun run check` = package tarball validation (`publint`/`attw` where configured), `bun run typecheck` = TypeScript checks, `bun run lint` = `bun lint`, `bun run format` = `bun fmt`.
- Formatting: remove Prettier/`.prettierrc`; state `bun fmt` with tabs configured in `bunfig.toml`.
- Changeset: `bunx changeset` (or `bun run --filter ...`? root no script).
- Keep @atcute preference/named imports/ESM/comments style guidance accurate; mention tests commands per package.

**Verify:** `grep -nEi 'pnpm|prettier|\.prettierrc' docs/src/content/docs/project/contributing.md` returns no stale tool references (except a deliberate historical note if any). Markdown renders (no broken relative links; check referenced paths exist).

### 2. Deduplicate and update `AGENTS.md` / `CLAUDE.md`

Choose one source of truth:
- Preferred: keep `AGENTS.md` as the canonical file and replace `CLAUDE.md` with a relative symlink to `AGENTS.md` (`ln -s AGENTS.md CLAUDE.md`) so tools that read either see identical content. If symlinks are unsuitable, make `CLAUDE.md` a short pointer ("See AGENTS.md") instead of duplication. Do not leave byte-identical copies.
- Update `AGENTS.md` content from live repository facts:
  - Repository root is `cirrus`; plans paths reflect actual directories (`plans/complete/oauth-provider.md`, `plans/complete/migration-wizard.md` etc.; consider listing plans dynamically or avoid volatile per-plan links).
  - Package layout includes packages/pds, oauth-provider, create-pds, upgrade-pds, spaces, space-conformance, space-conformance-matrix, apps/check, docs, demos/pds.
  - Commands section clarifies root `bun run check` is package validation, `bun run typecheck` is typecheck, `bun run lint`, `bun run format`; package-level `dev` exists for pds/oauth-provider/spaces (tsdown watch); root build before tests note if relevant.
  - Required vs optional env vars corrected: single-user requires DID/HANDLE/PDS_HOSTNAME/AUTH_TOKEN/SIGNING_KEY/SIGNING_KEY_PUBLIC/JWT_SECRET/PASSWORD_HASH; multi-tenant requires PDS_HOSTNAME/ADMIN_TOKEN/ACCOUNT_ENCRYPTION_KEY (and bindings); optional BLOBS/EMAIL/DATA_LOCATION/etc. Include multi-tenant and Spaces vars/bindings or point to `PDSEnv`/reference docs without contradicting.
  - Session access token lifetime 120 minutes (refresh 90 days) matching `session.ts`.
  - Remove volatile exact test counts (or replace with "run `bun run test`; counts change" / computed command) rather than stale numbers.
  - Update Firehose/endpoints statements that are stale if present; keep accurate decided tradeoffs/design notes.
- Check CLAUDE.md/AGENTS.md references to `.prettierrc`, pnpm, nonexistent `dev` are gone.

**Verify:** `test -L CLAUDE.md` or `diff -q`/pointer check; grep stale strings (`plans/todo/oauth-provider`, `170 unit tests`, `60 min`, `pnpm`, `Prettier`) in AGENTS.md/CLAUDE.md returns none.

### 3. Sweep pnpm/Prettier commands in docs and templates

Replace package-manager commands with bun equivalents (`bunx wrangler ...`, `bunx pds ...`, `bun install`, `bun run ...`) in the files listed in Scope. For docs that intentionally say any package manager works (e.g. prerequisites), keep neutral wording if accurate, but remove directives that fail in this repo. In `packages/create-pds/templates/pds-worker/wrangler.jsonc:3` change comment `pnpm pds init` to actual current command (`bunx create-pds` or check package docs; verify exact package name/bin from `packages/create-pds/package.json` and README/code, don't guess). In `env.example:2` update instruction accordingly. Fix `space-conformance-matrix/README.md` mention of `pnpm-workspace.yaml`: trustedDependencies lives in root `package.json` (verify before editing).

Do not blindly `sed` all pnpm mentions in docs—inspect each match (`grep -rn "pnpm" docs packages apps demos README.md AGENTS.md`) and fix instructions; leave legitimate mentions in historical/changelog/upgrade notes if they describe past versions and would be misleading to change? Note: `packages/upgrade-pds/CHANGELOG.md` etc. historical should be left untouched. Scope only docs/templates listed/current guides.

**Verify:** grep current docs/templates for `pnpm` and `Prettier`; every remaining hit is either historical changelog/plan or intentionally explanatory. Ensure changed commands match scripts/bin names in manifests.

### 4. Add the missing `dev` script to pds

In `packages/pds/package.json`, add `"dev": "tsdown --watch"` (confirm `tsdown` is available/configured same way as build; match `oauth-provider`/`spaces` scripts and package tsdown config). Ensure root/filters discover it. If pds dev needs build of workspace deps, document running root build once or note.

**Verify:** `bun run --filter @getcirrus/pds dev --help`? Running watch will not exit; instead verify script exists in manifest and run a timeout smoke (`timeout 10 bun run --filter @getcirrus/pds dev` expect watch starts with no config error; if environment lacks node_modules, note and rely on CI/build). Do not leave long-running process.

### 5. Check docs links/references

Verify changed docs paths exist. Optionally add a small CI link-checker? Out of scope unless trivial; do not add network-dependent checks. Ensure docs sidebar/links unaffected (new pages in other plans).

## Test plan

Documentation-only; verification is grep/assertion based:
- No stale pnpm/Prettier/nonexistent dev instructions in changed contributor docs/templates.
- AGENTS/CLAUDE single source and no stale plan paths/counts/session lifetime/contradictory env requirements.
- `contributing.md` commands all exist in root/package manifests.
- pds dev script present; `bun run build`/`bun run check` unaffected.

## Done criteria

- [ ] `contributing.md` accurately describes bun workspace, commands, formatting, changesets, all packages, and dev script.
- [ ] `AGENTS.md`/`CLAUDE.md` deduplicated (symlink or pointer), updated plans/packages/commands/env/session lifetime, stale counts removed.
- [ ] pnpm/Prettier instructions removed from listed current docs/templates; historical changelogs untouched.
- [ ] `packages/pds` has a working `dev` script matching sibling packages.
- [ ] No broken internal doc links introduced; grep checks clean.

## STOP conditions

- `contributing.md`/`AGENTS.md` content differs substantially from described (someone already rewrote them); reconcile or report.
- The correct `create-pds` invocation cannot be determined from repo manifests/code; report instead of guessing.
- Adding `dev` script requires new devDependency or tsdown config that isn't present; report.
- Symlinks are problematic in the executor's environment; use pointer file approach.

## Maintenance notes

- Keep `AGENTS.md` as the single source; never create another full copy. If tooling requires `CLAUDE.md`, keep it a symlink/pointer.
- Avoid reintroducing volatile test counts/session lifetimes in agent docs; reference source constants/commands instead.
- Update contributing docs whenever root scripts or package layout changes; plan 007 covers reference/operator docs.
