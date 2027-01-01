# 008 — Align duplicated dependencies and toolchains

**Executor instructions:** Self-contained dependency plan. Verify manifests/lockfile/vitest config against Current state; STOP if already upgraded or structure changed. Only edit manifests, lockfile, test config, and build/test code strictly required by upgrades. Run the affected package tests/builds; do not hand-edit `bun.lock`—use `bun install`/`bun update` to regenerate.

**Drift check:** No `.git` metadata available; compare cited `package.json` versions, `bun.lock` duplicate entries, `packages/pds/vitest.config.ts`, and source imports with Current state.

## Status

- Priority: P2
- Effort: M–L
- Risk: MED (major `@atproto` upgrades can change record/CAR encoding; toolchain majors)
- Depends on: 001 (CI gates), 003/013 tests (recommended before large upgrades)
- Category: Dependencies / tech debt
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

The monorepo carries duplicate major versions that increase Worker bundle size and create cross-package runtime identity hazards:

- `packages/spaces` pins `jose ^5.2.0` while `pds`/`oauth-provider` pin `jose ^6.1.3` (lock has nested 5.10.0). Because of this, `packages/pds/vitest.config.ts` has a custom resolver redirecting `jose@5` to its browser build with a stale comment blaming `@atproto/space` (locked `@atproto/space` has no jose dep; jose 5 leaks via `@atproto/jwk-jose`).
- `@atproto` stack split: pds uses `@atproto/crypto ^0.4.5`, `lex-cbor ^0.0.3`, `lex-data ^0.0.3`, `lex-json ^0.0.11`, `repo ^0.8.12`; spaces/oauth-provider devDeps use `crypto ^0.5.9`/`lex-* ^0.1.11`; oauth-provider devDeps use `@atproto/repo ^0.8.12`, `@atproto/crypto ^0.4.5`. Lock has multiple `@atproto/crypto`, `lex-data` (0.0.3, 0.0.11, 0.1.11) copies. PDS passes its 0.4.5 keypair into spaces; spaces `src/types.ts` uses structural keypair typing to tolerate skew.
- Toolchain drift: `apps/check` uses TypeScript `^6.0.3` + Vite `^8.0.14`; rest uses TS `^5.9.3` / Vite `^6.4.1`; `docs` forces Vite `^7` (Astro peer constraint); `@cloudflare/workers-types` is `^4.20251225.0` in oauth-provider vs `^4.20260524.1` in pds/spaces.

`jose` alignment is low risk and high leverage; `@atproto` alignment is larger/riskier and must be staged.

## Current state

- `packages/spaces/package.json:29` `"jose": "^5.2.0"`; uses `createLocalJWKSet`/`jwtVerify` in `packages/spaces/src/attestation.ts:15` (APIs exist in jose 6; verify).
- `packages/pds/package.json:46` `jose ^6.1.3`; `packages/oauth-provider/package.json:32` `jose ^6.1.3`.
- `packages/pds/vitest.config.ts:6-17,36-46` custom resolver plugin for jose@5 browser build; stale comment says `@atproto/space` depends on jose@5. `bun.lock` shows `@getcirrus/spaces/jose` 5.10.0 alongside root jose 6.1.3; `@atproto/jwk-jose` appears to pull jose 5.
- `packages/pds/package.json` dependencies: `@atproto/crypto ^0.4.5`, `lex-cbor ^0.0.3`, `lex-data ^0.0.3`, `lex-json ^0.0.11`, `repo ^0.8.12`; devDeps include `@atproto/api ^0.18.9`, `@atproto/space ^0.1.0`.
- `packages/spaces/package.json` dependencies include `@atproto/crypto ^0.5.9`, `lex-cbor ^0.1.11`, `lex-data ^0.1.11`, `lex-json ^0.1.11`, `@atproto/space ^0.1.0`; devDeps `@atproto/jwk-jose ^0.2.1`.
- `packages/oauth-provider/package.json` devDeps `@atproto/crypto ^0.4.5`, `@atproto/repo ^0.8.12`, `@cloudflare/workers-types ^4.20251225.0`.
- `apps/check/package.json` devDeps `typescript ^6.0.3`, `vite ^8.0.14`, `wrangler ^4.94.0`; aliases space-conformance source in `apps/check/vite.config.ts`/`tsconfig.json`. No tests.
- `docs/package.json` overrides/forces `vite ^7` (Astro constraint).
- Root `packageManager` bun@1.5.0; lockfile `bun.lock`.

## Commands

| Purpose | Command |
|---|---|
| Install/update lock | `bun install` (after manifest edits; `bun update <pkg>` as needed) |
| Build all | `bun run build` |
| All tests | `bun run test` |
| PDS e2e/unit | `bun run --filter @getcirrus/pds test` / `bun run --filter @getcirrus/pds test:e2e` |
| Spaces tests | `bun run --filter @getcirrus/spaces test` |
| OAuth tests | `bun run --filter @getcirrus/oauth-provider test` |
| Typecheck/lint/format/knip | `bun run typecheck`, `bun run lint`, `bun run format:check`, `bun run knip` |

## Scope

In scope:
- `packages/*/package.json`, `apps/check/package.json`, `docs/package.json` (versions only)
- `bun.lock` (via bun, not manual edits)
- `packages/pds/vitest.config.ts` and imports/type workarounds strictly needed by dependency upgrades
- Source compatibility fixes required by upgrades (prefer minimal, covered by tests)
- A duplicate-version check script/workflow optional (see Step 4)

Out of scope:
- Unrelated refactors of repo/CAR code
- Upgrading Wrangler/Astro/Cloudflare runtime unless required by alignment
- Adding new features

## Git workflow

If git exists, branch `advisor/008-dependency-alignment`; commit per dependency group so a problematic group can be reverted. Do not push/PR. No `.git` here.

## Steps

### 1. Align `jose` on v6 (do first, separate commit)

- Change `packages/spaces/package.json` `"jose"` to `"^6.1.3"` (match pds/oauth-provider).
- Run `bun install` and inspect `bun why jose` / lock for remaining jose 5 copies (likely from `@atproto/jwk-jose`; if that package still requires jose 5, evaluate upgrading `@atproto/jwk-jose`/its parents or accept a single nested copy only if unavoidable and report).
- Update `packages/pds/vitest.config.ts`: remove or simplify the custom jose@5 resolver plugin if no jose 5 remains; fix stale comment. If a jose 5 copy remains due to an upstream dependency used in tests, keep the resolver only if needed and correct the comment to name the real dependency (`@atproto/jwk-jose`), with a comment explaining workerd/node compat reason. Do not remove an alias that tests still need for workerd correctness (`@atcute/uint8array` alias must stay).
- Run spaces tests (`attestation.test.ts` especially) and PDS tests/e2e to confirm sign/verify under workerd with jose 6.

**Verify:** `bun pm ls --all | grep jose` (or `grep` lock) shows one jose major (6.x) or documented justified nested copy; spaces + pds tests pass; build succeeds.

### 2. Align `@atproto` lex/crypto/repo stack (staged, riskier)

First determine the current compatible set from `bun.lock`/npm packages already used by spaces (`@atproto/crypto ^0.5.9`, `lex-* ^0.1.11`) and repo's latest compatible 0.x (spaces may not use `@atproto/repo`; pds does). Check `@atproto/repo` version used by `@atproto/api ^0.18.9`/existing lock; upgrade pds deps in lockstep to versions that share `lex-cbor`/`lex-data`/`lex-json`/`crypto`.
- Update `packages/pds/package.json` (and `oauth-provider` devDeps if needed) to the same `@atproto/crypto`, `@atproto/lex-cbor`, `@atproto/lex-data`, `@atproto/lex-json`, `@atproto/repo` generations as spaces/current.
- Run `bun install`; inspect type errors across `packages/pds/src/repo/*`, `validation.ts`, `spaces.ts`, `cbor-compat.ts`, OAuth/space types. Fix API changes (CID/asCid/isBlobRef imports, keypair types, repo BlockMap imports). Remove structural keypair workaround in `packages/spaces/src/types.ts` only if both sides now share identical keypair types and tests pass; otherwise keep and document.
- Run full PDS unit, CLI, e2e plus Spaces/OAuth tests and build. Pay special attention to CAR export/import, blob refs, record validation, migration tests, conformance (`packages/pds/test/conformance.test.ts`, `blob-ref-normalization`, `blobs`, `migration`, `spaces`).
- If upgrade reveals fundamental breaking changes or requires large rewrites, STOP and report the incompatible matrix instead of forcing partial upgrades. It is acceptable to land only `jose` (Step 1) + toolchain alignment if `@atproto` needs a separate project.

**Verify:** lock has a single resolved version per `@atproto/*` package used across workspace (or clearly documented unavoidable duplicates); `bun run build`, `bun run test`, `bun run --filter @getcirrus/pds test:e2e` pass.

### 3. Reduce toolchain drift

- TypeScript: align `apps/check` to workspace TS `^5.9.3` if its config/code doesn't require TS 6 features; run `apps/check` `bun run check` (tsc --noEmit) and build. If TS 6 is required (e.g. config option used), document the exception in README/plan note rather than downgrading blindly.
- Vite: align `apps/check` to the workspace Vite major (`^6.4.1` or the version compatible with `vite-plugin-solid`/its config; inspect `apps/check/vite.config.ts` and devDeps) so only Astro's forced Vite 7 (docs) remains distinct. If Vite 8 is needed by Solid plugin/config, document exception; at minimum avoid three majors where possible.
- `@cloudflare/workers-types`: bump `oauth-provider` devDep to match pds/spaces `^4.20260524.1` (or the current latest used) and fix any type breakage in oauth-provider tests; run tests/typecheck.
- Do not fight Astro's Vite 7 peer dependency in docs unless straightforward; document it if it remains.

**Verify:** lock lists one TS version (or documented exception), Vite majors reduced with justification, one workers-types; apps/check build/check and oauth-provider tests/typecheck pass.

### 4. Add duplicate-version guard (optional but recommended)

Add a small script (e.g. `scripts/check-duplicates.ts`) using Bun/lockfile parsing or `bun pm ls --all` output to fail CI on duplicate majors of key packages (`jose`, `typescript`, `vite`, `@atproto/crypto`, `@atproto/lex-*`, `@cloudflare/workers-types`) with an allowlist/exception mechanism. Add root script and a step in `test.yml` after install. Keep it deterministic and offline (parse `bun.lock` JSONC/text rather than network). If this grows complex, skip and document the duplicate audit command in contributor docs instead; do not add a flaky network check.

**Verify:** script passes on aligned tree and fails on a synthetic duplicate fixture.

### 5. Build/test/format

Run `bun run build`, `bun run typecheck`, `bun run test`, `bun run lint`, `bun run format:check`, `bun run knip`, plus PDS e2e. Update any docs that mention versions if stored (avoid duplicating version tables).

## Test plan

- Existing package tests + PDS e2e are the primary guard, especially Spaces attestation (jose 6), repo/CAR/record validation/migration/conformance tests (`@atproto` alignment), oauth-provider tests (workers-types), and apps/check tsc/build.
- Add a duplicate-version guard test if script added.
- No new behavior tests needed for pure version bumps unless API changes require compatibility tests.

## Done criteria

- [ ] `jose` is aligned to v6 across spaces/pds/oauth-provider (or only justified upstream nested copy remains) and the stale pds vitest resolver is removed/corrected without breaking workerd tests.
- [ ] `@atproto` lex/crypto/repo stack is aligned where feasible, with all affected tests/e2e green; otherwise staged report identifies blockers with only safe alignments landed.
- [ ] Toolchains (`typescript`, `vite`, `workers-types`) aligned or documented exceptions; apps/check still builds/checks.
- [ ] Optional duplicate guard implemented or audit command documented.
- [ ] Full build/typecheck/test/lint/format/knip pass; lockfile updated via bun only.

## STOP conditions

- Upgrading `@atproto/repo` or lex packages requires large behavioral rewrites or changes wire formats unexpectedly, causing conformance/e2e failures that can't be fixed within scope; revert that step, keep safe alignment (jose/toolchains), and report matrix.
- `jose` 6 breaks workerd signing/verification in spaces attestation and cannot be fixed with test config; report and leave jose 5 with documented security note.
- Dependency installation fails due network/environment; report blockers, do not hand-edit lockfile.
- Package versions have already moved beyond described state; re-evaluate.

## Maintenance notes

- Prefer workspace-aligned dependency ranges and periodically run duplicate audit; avoid adding nested copies without documenting why.
- `@atproto` lex/repo packages are on 0.x; treat upgrades as potentially breaking and require conformance/CAR tests.
- Keep `@atcute` preference (AGENTS.md): avoid adding new `@atproto` dependencies where `@atcute` equivalent exists; @proto remains for repo/crypto internals.
- If duplicate guard allowlist is added, include package name + reason + owner to review on upgrades.
