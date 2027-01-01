# 001 — Repair CI workflows and establish real quality gates

**Executor instructions:** This plan is self-contained. Read the Current state section, verify the live files match it, then implement the steps. You may only edit files listed in Scope. Do not change application behavior unrelated to CI/typecheck/tests. Run every verification command listed for changed packages.

**Drift check:** This workspace has no `.git` metadata, so there is no commit SHA to compare. Before editing, open `.github/workflows/test.yml`, `.github/workflows/e2e.yml`, root `package.json`, and every package manifest named below. If the excerpts below do not match the live files, STOP and report what changed.

## Status

- Priority: P1
- Effort: S–M
- Risk: LOW–MED (first real typecheck may expose latent errors)
- Depends on: none
- Category: DX / CI / tests
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

GitHub Actions cannot parse `.github/workflows/test.yml` or `.github/workflows/e2e.yml` because their `actions/setup-node@v6` `with:` block is misindented. As a result, PRs and pushes to `main` never run build, package checks, unit/CLI tests, knip, or e2e; only `release.yml` (build + check, no tests) runs. Separately, the root `typecheck` script checks only `packages/pds/tsconfig.json` (`include: ["src"]`, not tests), is not invoked by any workflow, and package `check` scripts only run `publint` / `attw`. Lint and format-check are never gated. The CI comment falsely claims type-checking runs.

There is also a stale skipped e2e test for `com.atproto.sync.getLatestCommit`, whose endpoint is already implemented.

## Current state

`.github/workflows/test.yml:15-19` and `.github/workflows/e2e.yml:15-19` both contain:

```yaml
      - name: Setup Node
        uses: actions/setup-node@v6
        with:
                    check-latest: true
          registry-url: "https://registry.npmjs.org"
```

`Bun.YAML.parse` fails both files with `SyntaxError: YAML Parse error: Unexpected token`. Other workflows (`release.yml`, `pkg-pr-new.yml`, `claude.yml`) parse cleanly.

`test.yml` steps: checkout, Setup Bun 1.5.0, Setup Node, `bun install --frozen-lockfile`, Build (`bun run build`), comment claiming type-checking/package validation, Check (`bun run check`), Test (`bun run test`), Knip (`bun run knip`). There is no `bun run typecheck`, `bun run lint`, or `bun run format:check`.

Root `package.json` scripts include:

```json
"format:check": "bun fmt --check packages demos apps docs",
"lint": "bun lint packages demos apps",
"typecheck": "bun check --no-script -p packages/pds/tsconfig.json",
"knip": "knip"
```

`packageManager` is `bun@1.5.0`. Package `check` scripts:
- `packages/pds`: `publint && attw --pack --ignore-rules=cjs-resolves-to-esm`
- `packages/oauth-provider`, `packages/spaces`: `publint && attw ...`
- `packages/create-pds`, `packages/upgrade-pds`: `publint` only
- `apps/check`: `tsc --noEmit` (no `test` script)

Package tsconfigs for pds/oauth-provider/spaces/create-pds/space-conformance include only `src`; `packages/pds/test/tsconfig.json` exists and extends the package config for tests; `packages/upgrade-pds` includes src+test.

`packages/pds/e2e/export.e2e.ts:89-120` has a skipped `describe.skip("getLatestCommit", ...)` with a stale TODO saying the endpoint is unimplemented; the endpoint is registered in `packages/pds/src/index.ts` (`/xrpc/com.atproto.sync.getLatestCommit`).

## Commands

Run from repository root unless noted. Node modules are currently absent; the executor may run `bun install` (this is allowed for implementation, unlike the read-only audit).

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build all | `bun run build` |
| Package checks | `bun run check` |
| All tests | `bun run test` |
| Typecheck all | `bun run typecheck` |
| Lint | `bun run lint` |
| Format check | `bun run format:check` |
| Workflow YAML check | `bun run workflows:check` (script added by this plan) |
| Unused exports | `bun run knip` |
| PDS e2e | `bun run --filter @getcirrus/pds test:e2e` |

## Scope

In scope:
- `.github/workflows/test.yml`, `.github/workflows/e2e.yml` (and any other workflow containing the malformed setup-node block if found)
- Root `package.json` (scripts only)
- Each workspace package `package.json` and a typecheck tsconfig where needed: `packages/pds`, `packages/oauth-provider`, `packages/spaces`, `packages/create-pds`, `packages/upgrade-pds`, `packages/space-conformance`, `apps/check`
- New `scripts/check-workflows.ts` (or `.mjs`) and its root script
- Type-only fixes revealed by the new typecheck scripts (no behavior changes; if a fix is not mechanical, STOP and report)
- `packages/pds/e2e/export.e2e.ts` to enable/repair the skipped test
- Tests required to cover the workflow check if you add one

Out of scope:
- Adding `dev` scripts or rewriting contributor docs (plan 006)
- Dependency major upgrades (plan 008)
- Changing the `check` script semantics for publishing (`publint`/`attw` stay; typecheck is a separate script)
- Application feature changes

## Git workflow

No `.git` exists in this snapshot. If you are working in a normal checkout, create branch `advisor/001-ci-and-quality-gates` and commit per logical step. Do not push or open a PR unless explicitly asked.

## Steps

### 1. Fix the malformed workflow YAML

In both `.github/workflows/test.yml` and `.github/workflows/e2e.yml`, align the `with:` keys. Prefer removing `check-latest: true` entirely (not needed for a pinned Node action) and keeping:

```yaml
      - name: Setup Node
        uses: actions/setup-node@v6
        with:
          registry-url: "https://registry.npmjs.org"
```

Also remove or correct the misleading comment above `bun run check` in `test.yml` so it describes packaging validation rather than type-checking.

**Verify:** `bun -e 'for (const f of [".github/workflows/test.yml",".github/workflows/e2e.yml"]) { Bun.YAML.parse(await Bun.file(f).text()); console.log(f, "OK"); }'`
Expected: both print `OK`. If you have `actionlint` available, run it; do not add a network-installed binary to CI unless the workflow already supports it.

### 2. Add a workflow YAML validation script

Create `scripts/check-workflows.ts` that:
- reads every `*.yml` / `*.yaml` file in `.github/workflows` using `Bun.YAML.parse`,
- prints each filename and `OK`,
- exits non-zero with the parse error if any file fails.

Add root script `"workflows:check": "bun scripts/check-workflows.ts"` to `package.json`. Add a workflow step in `test.yml` after Setup Bun and before install:

```yaml
      - name: Validate workflow YAML
        run: bun run workflows:check
```

**Verify:** `bun run workflows:check` → all workflow files print OK. Temporarily introducing bad indentation must fail; revert the temporary change.

### 3. Give every package a real typecheck script

For each package, add a `"typecheck"` script that runs TypeScript with `--noEmit` over **both source and tests** using the package's installed TypeScript (or root TypeScript if that is the existing convention; confirm `typescript` is in root/package devDependencies). Use the existing `packages/pds/test/tsconfig.json` for pds tests. For packages whose tests are not included in any tsconfig, create `test/tsconfig.json` (or `tsconfig.typecheck.json`) that extends the package tsconfig and includes `src` and `test`, plus needed ambient types (e.g. `@cloudflare/vitest-plugin/types` for Cloudflare tests, `vitest` if tests rely on globals). Do not change build tsconfigs if it would alter `tsdown` dts output.

Suggested scripts (adapt to each package's actual tooling and existing root `bun check` syntax; the goal is one command per package):

- `packages/pds`: `"typecheck": "bun check --no-script -p tsconfig.json && bun check --no-script -p test/tsconfig.json"` (match root's existing command style if `bun check` is the installed way; otherwise use `tsc --noEmit -p ...` consistently)
- `packages/oauth-provider`, `packages/spaces`, `packages/create-pds`, `packages/upgrade-pds`, `packages/space-conformance`: verify/construct test tsconfig and add equivalent script
- `apps/check`: add `"typecheck": "tsc --noEmit"` (its existing `check` is `tsc --noEmit`; keep `check` unchanged if scripts expect it)

Update root `"typecheck"` to run all packages:

```json
"typecheck": "bun run --filter '@getcirrus/*' --filter 'create-pds' --filter 'upgrade-pds' typecheck"
```

Include `apps/check` explicitly if the filter does not cover it (the `@getcirrus/*` filter does include `@getcirrus/check`, but verify the package name/script).

**Verify:** `bun run typecheck` exits 0. If errors appear:
- Fix mechanical type errors in tests/source that do not change runtime behavior; run the affected package tests.
- If a package needs missing type packages, check whether they are already in devDependencies; installing a new devDependency is allowed only if strictly needed and should be reported.
- If the number of pre-existing type errors is large or requires behavior changes, STOP and report the error list instead of disabling checks or casting to `any`.

### 4. Add quality gates to `test.yml`

After the Build step and before/after Check as appropriate, add steps:

```yaml
      - name: Typecheck
        run: bun run typecheck

      - name: Lint
        run: bun run lint

      - name: Format check
        run: bun run format:check
```

Keep existing `Check`, `Test`, and `Knip` steps. Confirm generated files are not required for typecheck (CI runs Build first, so workspace `dist` types exist).

**Verify:** locally run in order: `bun install --frozen-lockfile`, `bun run workflows:check`, `bun run build`, `bun run typecheck`, `bun run check`, `bun run test`, `bun run lint`, `bun run format:check`, `bun run knip`. If lint/format reports pre-existing issues, fix them mechanically with `bun run format` for formatting and targeted fixes for lint; do not weaken lint rules. Record any non-mechanical lint/type failures as STOP.

### 5. Enable the stale skipped `getLatestCommit` e2e test

Open `packages/pds/e2e/export.e2e.ts`. Remove `describe.skip` and the stale TODO around the test. Compare its expectations with `packages/pds/src/xrpc/sync.ts` `getLatestCommit` and other enabled sync e2e tests. If it needs fixture setup already used by neighboring tests, reuse that; if it fails because the endpoint response differs, fix the test expectation to match the implemented endpoint (do not change the endpoint in this plan). If the test requires a live external service or cannot run locally, STOP and report why rather than deleting coverage.

**Verify:** `bun run --filter @getcirrus/pds test:e2e` passes (or the specific file: `bunx vitest run --config packages/pds/vitest.config.e2e.ts packages/pds/e2e/export.e2e.ts` adapted to package cwd).

### 6. Add tests for the workflow YAML check

If `scripts/check-workflows.ts` is a standalone script, add a small unit test under an appropriate existing test location (or keep it trivial and verified by CI step). At minimum, verify the script fails on malformed YAML using a temp directory/fixture; do not depend on mutating real workflows.

## Test plan

- Regression coverage for the security/CI mechanics is inherently command-based plus one unit test for the workflow script.
- Enable `export.e2e.ts` `getLatestCommit` coverage (Step 5).
- Existing test suites remain green: `bun run --filter @getcirrus/pds test:unit`, `bun run --filter '@getcirrus/oauth-provider' test`, `bun run --filter '@getcirrus/spaces' test`, etc., via `bun run test`.

## Done criteria

- [ ] `.github/workflows/*.yml` all parse with `Bun.YAML.parse` and `bun run workflows:check` passes.
- [ ] `test.yml` runs validate-YAML, build, typecheck, check, lint, format:check, test, knip.
- [ ] `e2e.yml` parses and its existing steps remain.
- [ ] Root `bun run typecheck` checks every package's source and tests (not just pds src) and exits 0 after fixes.
- [ ] `bun run build`, `bun run check`, `bun run test`, `bun run lint`, `bun run format:check`, `bun run knip` all exit 0.
- [ ] `getLatestCommit` e2e test is enabled and passes; no `describe.skip` remains for an implemented endpoint.
- [ ] No changes to publish `check` semantics or unrelated application behavior.

## STOP conditions

- Live workflow files/manifests do not match the excerpts.
- Enabling typecheck/lint exposes a large set of non-mechanical or behavioral errors that cannot be fixed within the scope above.
- `bun install` fails due to network/environment restrictions; report the blocker and leave no partial unrelated changes.
- The `getLatestCommit` e2e test needs a missing endpoint or infrastructure that is not present in the repo.

## Maintenance notes

- Keep `workflows:check` in CI so future workflow edits fail fast.
- When adding a new package, add its `typecheck` script and make sure root filters include it. Prefer explicit filters if the package is not under `@getcirrus/*`/the existing CLI list.
- Do not fold `publint`/`attw` into `typecheck`; they serve different purposes (package tarball validation vs types).
- If `tsconfig` includes tests and causes `tsdown` dts build to pick up tests, use a separate `tsconfig.typecheck.json` instead of expanding the build tsconfig.
