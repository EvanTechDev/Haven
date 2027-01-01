# 014 — Document, test, and make the check.cirrus.earth verifier shareable/CI-capable

**Executor instructions:** Self-contained feature/docs plan. Verify live `apps/check` structure/config/checks, docs monitor page, and package patterns; STOP if materially changed. Only edit files in Scope. Keep anonymous/read/write probes safe and clearly labeled; no credential handling changes.

**Drift check:** No `.git` metadata available; compare `apps/check` source/package/wrangler config, `packages/space-conformance` CLI, `docs/src/content/docs/operate/monitor.md`, deploy checklist, root README, and docs sidebar with Current state.

## Status

- Priority: P3
- Effort: M
- Risk: LOW–MED (public write probes need rate limits/abuse consideration)
- Depends on: 001 (tests/CI); coordinate 007 docs links
- Category: Direction — verifier / ecosystem / docs
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

`apps/check` is a production-deployed Solid SPA verifier at `https://check.cirrus.earth` (`wrangler.jsonc` route) with check suites for identity, server, repo read/write, blobs, firehose, OAuth discovery, account, plus Spaces conformance. But:
- It has no README, no docs mention (monitor page only lists `pds status`, dashboard, Cloudflare logs; deploy checklist suggests manual curl/@atcute/cli), and no tests (0 test files).
- Recent runs are stored only in browser `localStorage` (`src/lib/recent.ts`), so results can't be shared, attached to issues/PRs, or run in CI.
- Published `@getcirrus/space-conformance` already demonstrates demand for a CLI-distributed check suite. Users/hosting providers can't discover or leverage the verifier systematically.

This plan documents it, adds a shareable/JSON report export, adds basic tests, and optionally extracts a CLI/Action for CI (or stages the CLI design with clear scope).

## Current state

- `apps/check/package.json`: private `@getcirrus/check` v0.0.0, scripts `dev`, `build`, `preview`, `wrangler:dev`, `deploy`, `check: tsc --noEmit`; no `test` script. Dependencies include `@getcirrus/space-conformance` workspace, `solid-js`; devDeps TypeScript ^6.0.3, Vite ^8.0.14, Wrangler ^4.94.0. Aliases `space-conformance` source in `vite.config.ts`/`tsconfig.json`.
- Files: `.gitignore`, `index.html`, `package.json`, `src/{App.tsx, SpacesConformanceView.tsx, app.css, main.tsx, runner.ts, types.ts, vite-env.d.ts, worker.ts}`, `tsconfig.json`, `vite.config.ts`, `wrangler.jsonc`, no README/tests.
- `apps/check/wrangler.jsonc:16` routes `check.cirrus.earth`; worker likely serves SPA assets (`worker.ts` inspect).
- `src/checks/index.ts` (referenced; verify actual path/import) defines checks: identity, server, repo read/write, blobs, firehose, OAuth discovery, account (read/anon/write categories). `runner.ts` executes checks; `types.ts` result types; `src/lib/recent.ts` persists recent runs in `localStorage` (lines ~12-36).
- `packages/space-conformance/package.json` published 0.2.0 with `bin`, CLI usage in package root (README missing currently; plan 007 adds). It can be referenced for CLI packaging pattern.
- Docs: `docs/src/content/docs/operate/monitor.md:6` lists only `pds status`, dashboard, Cloudflare logs; verifier absent. Root README package table omits `apps/check` (plan 007 adds). Deploy checklist suggests manual curl and `@atcute/cli`; no check.cirrus.earth mention. `docs/src/content/docs/operate/admin-dashboard.md` created by 010 could link verifier? optional.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Apps/check typecheck | `cd apps/check && bun run check` (tsc --noEmit) |
| Apps/check build | `cd apps/check && bun run build` |
| Apps/check tests (new) | `cd apps/check && bun run test` (add script) |
| Docs build | run docs package build/check |
| Full workspace | `bun run build`, `bun run test`, `bun run typecheck` etc. |

## Scope

In scope:
- `apps/check/README.md` (new) and docs page `docs/src/content/docs/operate/verifier.md` or section in monitor/deploy docs + sidebar if new page
- `apps/check` source: JSON report export/shareable result mechanism, result schema, tests + test script/devDeps if adding Vitest (match workspace version ^4.1.12 or existing test patterns; apps/check is excluded from root test filter if no test script—update root filters? root test filter includes `@getcirrus/*` so adding `test` script makes it run automatically; verify root `test` filter includes @getcirrus/check via `@getcirrus/*` yes but no script currently causes error? Existing root test filter runs `bun run --filter '@getcirrus/*' ... test`; if package lacks test script Bun may skip? Adding `"test": "vitest run"` ensures run. Add vitest devDep matching workspace.)
- `apps/check/src` small changes for export/share/report and safe storage; `worker.ts` only if share persistence endpoint added (v1 URL-compressed/local file export avoids backend storage)
- Optional: published CLI/package for headless anonymous checks (could be new package or extended `apps/check` scripts; scope carefully—if too large, plan can specify a minimal `@getcirrus/check` CLI package or JSON export first and mark CLI as follow-up; user asked directions "尽量全写", include actionable design even if optional)
- Docs links from monitor/deploy/README (coordinate 007; add links now if pages exist)
- Tests for pure runner/report/check modules; rate-limit notes for public write probes

Out of scope:
- Redesigning check UI/visual identity or converting off Solid
- Storing all runs server-side in D1/R2/KV (unless lightweight share endpoint clearly justified; URL-encoded report avoids backend)
- Authenticated private account checks/credential storage (current anonymous/read/write probes only; do not add user secrets)
- Changing PDS runtime behavior

## Git workflow

If git exists, branch `advisor/014-check-verifier-surface`; do not push/PR. No `.git` here.

## Steps

### 1. Document the verifier

Add `apps/check/README.md`: purpose, deployed URL `https://check.cirrus.earth`, check categories (read actual `src/checks/index.ts`/runner to list accurately), anonymous/read/write safety notes, local dev/build/deploy/test commands, JSON report usage, limitations (probe PDS from browser, CORS requirements, no credentials). Add docs page/section (`docs/src/content/docs/operate/verifier.md` or append to `operate/monitor.md` and deploy checklist; add sidebar entry in `docs/astro.config.mjs` following existing Starlight sidebar structure). Link verifier in monitor page and deploy checklist troubleshooting/monitoring; mention in root README package table if not already (coordinate 007); template README optional link.
Verify docs build passes.

### 2. Add structured JSON report export/shareable results

Inspect `apps/check/src/types.ts`, `runner.ts`, `App.tsx`, `lib/recent.ts`:
- Define a stable serializable report schema (`formatVersion: 1`, generatedAt, target PDS/handle/DID, checker version/commit not required, app version, check results with id/name/category/status/statusText/duration/error/message, summary counts, optional Spaces conformance results). Redact any sensitive values; checks should never collect tokens/passwords; ensure error messages don't include URLs with credentials (probably none). Limit size (cap error/message lengths, omit huge details) so URL encoding feasible.
- Implement `buildReport(run)` pure function and JSON download in UI ("Export JSON report"), copy report to clipboard, and a shareable link if size permits:
  - Encode report compressed (e.g. `CompressionStream("deflate-raw")` + base64url) in URL hash `#report=...` or query param? Hash avoids server logs/referrer leakage; browser `location.hash` parsed on load to display imported report read-only, without persisting to localStorage automatically unless user saves. Check browser/Cloudflare compatibility of CompressionStream; fallback to uncompressed base64url with size cap (e.g. if JSON > ~50KB warn/only download file, no share URL). Report contains only public probe results, no secrets.
  - When loading `#report=...`, validate schema/size, show report view with target/timestamp/results, and a button "Save to recent"/"Run again". Never `eval`/unsafe HTML; Solid JSX escapes by default—ensure dynamic messages rendered as text, validate imported types before use.
  - Update `recent.ts` to store report format version and guard/parse localStorage data; add clear history action; keep results local otherwise.
- Optional shareable permalink without backend: URL-encoded hash is enough for small reports; if too big, document JSON file attach to issue. If you add server-side short share storage, needs rate limit/TTL/privacy review; avoid in v1.
- Add tests for report serialize/deserialize, schema validation, hash encode/decode roundtrip, size cap, malformed input/tampered hash handling, `recent.ts` migration/corruption handling, and summary calculation. Add Vitest devDep/config in apps/check; pure logic tests can run in node (no Workers pool needed unless worker tests); set `"test": "vitest run"` and verify root `bun run test` picks it up. If DOM/Solid component tests need jsdom (@solidjs/testing-library) avoid heavy deps—keep logic in pure TS modules for node tests; UI code review/manual.

### 3. Verifier checks quality/tests and probe safety

- Review `runner.ts`/checks for error handling/timeouts: ensure each check has fetch timeout (AbortSignal), CORS/mixed-content errors surface clearly, write checks clearly require opt-in and warn they create test records (clean up if applicable), no unbounded responses. Add pure testable helpers/unit tests for runner aggregation/timeouts with mocked fetch (possibly test check catalog list, summary). If check modules depend on browser APIs only, extract or test minimal parts; report coverage honesty.
- Public write probes rate limiting/abuse: check worker/check UI for consent before running write checks and whether endpoints are rate-limited by target PDS (PDS has rate limits for writes). Add warning/confirmation in UI for write mode if not present; optionally add a small Cloudflare rate limiting note/README. Don't add server-side write execution proxy; checks run from user's browser directly.
- Document that results depend on browser network/CORS and tests are informative, not authoritative security audits.

### 4. Optional CI/CLI capability (design and implement if reasonable)

If within reasonable scope, add a small CLI/headless mode that runs **read-only anonymous** checks:
Option A: extend `packages/space-conformance`-style new published package `@getcirrus/check`? apps/check is private; changing to publishable CLI needs build/config. Better minimal: add `apps/check/src/cli.ts` build output/bin (private app could still have `bin` for repo use?) or extract shared check catalog into a lightweight module/package imported by both SPA and CLI. For a plan for a weaker executor, avoid overcommitting: implement JSON export/share first (Step 2), and if adding CLI:
- Define a small runtime-agnostic module `packages/check-core` (or reuse pure check functions) with read-only checks using fetch + timeouts, CLI argument target PDS URL/handle/DID, outputs JSON/table, exit non-zero on failed checks; write checks behind explicit `--write` flag and strong warning.
- Could be a new workspace package `packages/check-cli` or add bin to `apps/check` with build via tsc/tsdown; ensure CI/tests. This adds substantial scope; plan instructs: implement only if time permits and keep read-only subset + tests; otherwise deliver documented design/roadmap in docs/README and mark as follow-up in plan 015. Do not block Step 1-3.
- CI Action example (`bunx check-cli ...` or curl-less workflow snippet) documented in docs if CLI exists.

### 5. Docs & discoverability

Ensure links from `operate/monitor.md`, `operate/deploy-checklist.md`, docs sidebar, root README, `apps/check/README.md`; mention `check.cirrus.earth` and CLI/JSON report in deploy/monitor guidance. Coordinate plan 007 edits (avoid conflicting repeated edits: if 007 not merged, make minimal targeted additions here; note coordination in final summary).

### 6. Verification

Run:
- `cd apps/check && bun install` (or root bun install), `bun run check`, `bun run test`, `bun run build`.
- Root `bun run test` includes new tests (verify root filter handles apps/check; if Bun filter errors when a package has no `test` script, adding script fixes; check other packages all have test scripts—space-conformance-matrix has no test? Root currently works in CI presumably Bun skips missing scripts; verify).
- Root `bun run typecheck`/lint/format/knip (apps/check typecheck TS version may change in plan 008; coordinate).
- Docs build.

## Test plan

Unit tests for pure report schema/encode/decode/validation/error cases and runner summary/aggregation with mocked fetch (if extractable); localStorage recent parsing robustness; check catalog expected IDs; CLI pure tests + mocked fetch if CLI implemented. No real network calls in tests. Static check that imported report strings rendered via Solid text nodes (no `innerHTML`/dangerous HTML). If browser testing infrastructure absent, document manual verification of UI export/import.

## Done criteria

- [ ] `apps/check/README.md` and docs page/monitor/deploy references describe verifier URL, check categories, safety, limitations, dev/test/deploy commands.
- [ ] JSON report export/download/copy and compressed hash share link implemented with schema validation, size cap, redaction/no secrets, safe rendering of imported reports; recent history handles versions/corruption and clear action.
- [ ] Check runner has fetch timeouts/clear errors; write probes have explicit confirmation/warnings; tests added for report/runner pure logic; apps/check has `test` script and tests run under root `bun run test`.
- [ ] Optional CLI/Action for read-only checks implemented with tests/docs OR explicitly deferred with a documented design next step (report status honestly).
- [ ] Docs build, apps/check check/test/build, root relevant lint/type/format pass.

## STOP conditions

- `apps/check` structure/complexity differs substantially from described or Solid build/test tooling can't run in environment; implement docs + pure module export/tests where possible and report UI build blocker.
- Adding JSON export requires exposing probe data that could include sensitive info (e.g., server responses with tokens); STOP and design redaction before shipping share links.
- CompressionStream/hash URL approach is incompatible with target browsers/Workers or URL length limits in practice; fallback to JSON file download only and document.
- CLI extraction would require large workspace/package changes beyond reasonable scope; defer to docs/roadmap and do not force partial publishable package.

## Maintenance notes

- Keep report schema versioned (`formatVersion`); when adding checks/categories update types, summary, docs, tests and keep old report parsing backward compatible where feasible.
- Never include credentials, request headers, or raw sensitive responses in reports/share links. Treat imported URL reports as untrusted input (size/schema validate before rendering).
- Coordinate with PDS CORS/rate limits if checks start testing new endpoints; keep write probes opt-in and clean up test records if supported.
- If CLI added, share check definitions with SPA to avoid drift; CI should run read-only checks only by default.
