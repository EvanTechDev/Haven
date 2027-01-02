# Advisor plans — Cirrus improvement roadmap

Generated: 2027-01-01 by the `improve` audit workflow. Second audit pass: 2027-01-02 at commit `3c19eac` (plans 016–026).
Repository snapshot (original plans 001–015): no `.git` metadata was available then, so those plans' drift checks are semantic; compare live files against the "Current state" excerpts and STOP on mismatch. The 2027-01-02 plans stamp commit `3c19eac` and include `git diff --stat` drift checks.

These plans are **proposals for implementation**, kept outside the project-owned `plans/` directory to avoid clashing with its complete/in-progress/todo layout. Nothing outside `advisor-plans/` was modified by the audit.

## Recommended execution order

| # | Plan | Priority | Effort | Depends on | Status |
|---|------|----------|--------|------------|--------|
| 001 | [CI and quality gates](001-ci-and-quality-gates.md) | P1 | S–M | — | DONE (verified 2027-01-02: `test.yml` valid and runs build/typecheck/lint/format/check/test/knip) |
| 002 | [XRPC proxy auth hardening](002-xrpc-proxy-auth-hardening.md) | P1 | S | 001 (recommended) | DONE (verified 2027-01-02: session liveness + scoped app-password checks present; remaining timeout/redirect hardening is plan 024) |
| 003 | [OAuth security hardening](003-oauth-security-hardening.md) | P1 | M | 001 (recommended) | TODO — remaining passkey/PAR/code-consumption items still open; new OAuth issues covered by 016/017 |
| 004 | [Multi-tenant handle verification](004-multitenant-handle-verification.md) | P1 | S–M | 001 | TODO — not re-verified in 2027-01-02 pass |
| 005 | [Spaces session liveness](005-spaces-session-liveness.md) | P2 | S | 001 | TODO — session liveness partially present; remaining Spaces issues covered by 020
| 006 | [Contributor and agent docs](006-contributor-and-agent-docs.md) | P2 | S–M | 001 | TODO |
| 007 | [Reference docs and READMEs](007-reference-docs-and-readmes.md) | P2 | M | 006 | TODO |
| 008 | [Dependency alignment](008-dependency-alignment.md) | P2 | M–L | 001 | TODO |
| 009 | [Multi-tenant performance](009-multitenant-performance.md) | P2 | S–M | 001 | TODO |
| 010 | [Admin dashboard web](010-admin-dashboard-web.md) | P1 | L | 003, 005 (auth consistency) | DONE (verified 2027-01-02: `apps/admin` React SPA present) |
| 011 | [TOTP user-facing surface](011-totp-user-surface.md) | P2 | M | 010 (if web UI reuses dashboard) | DONE (verified 2027-01-02: TOTP endpoints/UI present; portal QR/session bugs are plan 026) |
| 012 | [Multi-tenant admin CLI](012-multitenant-admin-cli.md) | P2 | M | 010 (shared API assumptions) | DONE (verified 2027-01-02: `packages/pds/src/cli/commands/admin.ts` present) |
| 013 | [Blob-inclusive backup/restore](013-blob-backup-restore.md) | P2 | M | — | TODO |
| 014 | [Check verifier surface](014-check-verifier-surface.md) | P3 | M | — | TODO |
| 015 | [Additional direction roadmap](015-direction-roadmap.md) | P3 | varies | — | TODO |

### Ordering notes

1. **Land 001 first.** The `test.yml` and `e2e.yml` workflows currently fail YAML parsing, so no PR or `main` run executes build/check/test/knip/e2e. Fixing 001 makes every later plan verifiable in CI.
2. Security plans **002 → 003 → 004/005** are independent of each other's code, but each should land with regression tests and rely on 001's CI to run them. 002 (proxy auth bypass) and 003 (OAuth passkey ack/PAR) are the highest severity.
3. Docs plans **006 → 007** should follow 001 because they document the new CI/typecheck commands. 008 (dependencies) can run in parallel with docs, but avoid running it simultaneously with 003 if both touch OAuth tests unless merged carefully.
4. **010 admin dashboard** depends on 005 for safe admin-token/session checks and benefits from 003's OAuth fixes. It should reuse 012's admin API shape; either 010 before 012 (dashboard drives API requirements) or 012 before 010 (CLI wraps same API) is fine, but keep endpoint contracts identical.
5. **011–015** are direction options. They should be scoped individually; 011 and 010 both touch the admin UI, so implement 010's shell/design system first.
6. 013 (backup/restore) and 014 (verifier surface) are independent of the rest.

## Vetted findings considered and rejected (do not re-report)

- **`/admin/accounts/create` and `/admin/accounts/migrate` missing `isAdmin`**: intentional. The multi-tenant operations guide explicitly says these two endpoints are authorized by a one-time invite token, not `ADMIN_TOKEN`; all other 12 admin routes enforce `isAdmin`. Do not add admin-token gates without a product decision.
- **Spaces beta lacks encryption at rest / multi-account / confidentiality**: documented alpha/beta tradeoff in `plans/in-progress/spaces.md`; access-control only is by design.
- **Single static `AUTH_TOKEN`, no public signup, single-user default, `upgrade-pds` having no structured manifest**: documented project tradeoffs.
- **Local feed generator self-fetch**: already tracked in `plans/in-progress/local-feed-resolution.md`.
- **Fixture `.dev.vars` in `packages/pds/e2e/fixture/`**: test fixture ignored by git; not a leaked production secret, and no secret values are reproduced here.
- **`/oauth/userinfo` in multi-tenant with unindexed legacy tokens**: token index covers indexed tokens; legacy scan window is intentional migration support.
- **Sync read routes / Spaces foreign-service JWT verification**: `did === env.DID`, readable/takedown checks, CID validation, audience/issuer checks were verified; no vulnerability found.
- **`getRepo` CAR excluding blobs**: not a code bug; the bug is the deploy-checklist wording plus missing backup/restore UX — addressed in plan 013.

## Audit scope and gaps

Audited: all workspace package manifests, workflows, docs config, root scripts, key PDS security paths (auth middleware, xrpc proxy, OAuth provider, tenant admin, tenant crypto, Spaces integration/auth, session/TOTP, sync routes), docs/config drift, dependency drift, and test inventory (72 test files across packages; `apps/check` has zero). Not audited exhaustively: every line of `packages/spaces/src/routes.ts` (2422 lines), every CLI command, every repo/storage query, or docs prose. No `apps/check` runtime or deployment verification.

---

## 2027-01-02 audit pass — plans 016–026

Scope: `packages/pds` core, `packages/oauth-provider`, `packages/spaces`, `apps/admin`, and `apps/check` (read-only audit with one subagent). All findings below were verified against source; no secret values were reproduced. No builds/tests/`bun audit` were run during the audit. The 2027-01-02 plans were written at commit `3c19eac`.

### Execution order & status

| # | Plan | Priority | Effort | Depends on | Findings covered | Status |
|---|------|----------|--------|------------|------------------|--------|
| 016 | [OAuth token client auth & localhost redirect](016-oauth-token-client-auth-and-redirect.md) | P1 | S | — | F1, F2 | TODO |
| 017 | [OAuth client metadata/JWKS hardening](017-oauth-client-metadata-and-jwks-hardening.md) | P1 | S–M | — | F10, F11 | TODO |
| 018 | [Multi-tenant directory & email-token lookup](018-multitenant-directory-and-email-token-lookup.md) | P1 | L | — | F6, F7 (+ direction 1) | TODO |
| 019 | [Account recovery/confirmation/delete flows](019-account-recovery-confirmation-and-delete-flows.md) | P1 | M | 018 | F3, F8, F15 (+ direction 2) | TODO |
| 020 | [Spaces authority, attestation, body limits](020-spaces-service-auth-attestation-and-body-limits.md) | P1 | S–M | — | F4, F16, F17 | TODO |
| 021 | [Spaces encryption & staged blob plaintext](021-spaces-encryption-and-staged-blobs.md) | P2 | M | 020 | F12 | TODO |
| 022 | [Spaces syncer registration quotas](022-spaces-syncer-registration-quotas.md) | P2 | M | 020 | F13 | TODO |
| 023 | [Spaces read/write RPC consolidation](023-spaces-read-rpc-consolidation.md) | P2 | M–L | 020, 022 | F18, F23 (+ direction 3) | TODO |
| 024 | [PDS rate limits & XRPC proxy hardening](024-pds-rate-limits-and-proxy-hardening.md) | P2 | S | — | F14, F22 | TODO |
| 025 | [PDS small hardening: passkey/dashboard/web-session](025-pds-small-hardening-passkey-dashboard-websession.md) | P3 | S | — | F19, F20, F21 | TODO |
| 026 | [Account portal TOTP QR & session refresh](026-account-portal-totp-and-session-refresh.md) | P2 | S–M | — | F5, F9 | TODO |

### Finding → plan map (user selected all 23 findings + all 3 directions on 2027-01-02)

- F1 OAuth refresh skips client auth → 016
- F2 localhost redirect_uri arbitrary remote target → 016
- F3 confirmEmail cross-account token acceptance → 019
- F4 Spaces `notifyCredentialsRevoked` missing host assertion → 020
- F5 TOTP secret sent to api.qrserver.com → 026
- F6 Multi-tenant email-token lookup O(N) DO RPCs → 018
- F7 Multi-tenant `resolveAccount` full scan + `searchAccounts` ignores cursor → 018
- F8 Dead `/account/delete` link → 019
- F9 AccountPortal never refreshes access JWT → 026
- F10 OAuth stale metadata/JWKS indefinite trust + unbounded cache → 017
- F11 OAuth metadata/JWKS fetch no size cap/redirect/deadline → 017
- F12 Spaces encryption downgrade + staged blob plaintext → 021
- F13 Unbounded syncer webhook registrations/fan-out → 022
- F14 Missing rate-limit buckets → 024
- F15 `requestPasswordReset` enumeration → 019
- F16 Spaces attestation unbounded exp/JSON size → 020
- F17 Spaces body limit trusts Content-Length / buffers first → 020
- F18 Spaces per-request DO RPC amplification + listSpaces fan-out → 023
- F19 Passkey registration token TTL slides → 025
- F20 Dashboard inline JSON `<` escaping → 025
- F21 `rememberedAccounts` sequential DO RPCs → 025
- F22 XRPC proxy fetch no timeout/redirect control → 024
- F23 `putRecord` preflight race/extra RPCs → 023

Directional suggestions adopted:
1. Unified multi-tenant directory query/index layer → plan 018.
2. Complete account self-service flows (delete route, portal refresh, local TOTP) → plans 019 and 026.
3. Spaces RPC consolidation + syncer quotas → plans 022 and 023.

### Ordering / conflict notes

1. Run plans touching the same files sequentially to avoid rebase conflicts: 016 → 017; 018 → 019; 020 → 021 → 022 → 023 (all edit `packages/spaces/src/routes.ts`; 021–023 also touch `space-do.ts`).
2. 024 and 025 are independent of the clusters above and of each other; 026 is independent.
3. Plan 018 must land before 019: 019's confirmEmail and delete route rely on the directory email-token index and lookup added in 018.
4. Each plan carries its own drift check, scope, verification commands, tests, and STOP conditions. Executors should not expand scope; source code is changed only by an executor, never by the advisor.

### Not audited / residual risk

- No test/build/`bun audit` run in audit pass; line numbers may drift — each plan includes a drift check.
- `apps/check` runtime/deployment, all CLI commands, `oauth-provider/ui.ts`, and large parts of `spaces/routes.ts` were not exhaustively reviewed.
- Finding F23 (`putRecord` preflight) was recorded with MED confidence from code citations; the plan instructs inspecting actual DO RPC signatures and STOP on mismatch.
