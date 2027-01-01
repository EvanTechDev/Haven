# Advisor plans — Cirrus improvement roadmap

Generated: 2027-01-01 by the `improve` audit workflow.
Repository snapshot: no `.git` metadata was available in this workspace, so plans cannot stamp a commit SHA. Each plan's drift check is therefore **semantic**: compare the live files against the "Current state" excerpts before editing and STOP on mismatch. `node_modules` was absent, so the audit was read-only and did not run tests/builds; every plan lists the exact verification commands to run after installing.

These plans are **proposals for implementation**, kept outside the project-owned `plans/` directory to avoid clashing with its complete/in-progress/todo layout. Nothing outside `advisor-plans/` was modified by the audit.

## Recommended execution order

| # | Plan | Priority | Effort | Depends on | Status |
|---|------|----------|--------|------------|--------|
| 001 | [CI and quality gates](001-ci-and-quality-gates.md) | P1 | S–M | — | TODO |
| 002 | [XRPC proxy auth hardening](002-xrpc-proxy-auth-hardening.md) | P1 | S | 001 (recommended) | TODO |
| 003 | [OAuth security hardening](003-oauth-security-hardening.md) | P1 | M | 001 (recommended) | TODO |
| 004 | [Multi-tenant handle verification](004-multitenant-handle-verification.md) | P1 | S–M | 001 | TODO |
| 005 | [Spaces session liveness](005-spaces-session-liveness.md) | P2 | S | 001 | TODO |
| 006 | [Contributor and agent docs](006-contributor-and-agent-docs.md) | P2 | S–M | 001 | TODO |
| 007 | [Reference docs and READMEs](007-reference-docs-and-readmes.md) | P2 | M | 006 | TODO |
| 008 | [Dependency alignment](008-dependency-alignment.md) | P2 | M–L | 001 | TODO |
| 009 | [Multi-tenant performance](009-multitenant-performance.md) | P2 | S–M | 001 | TODO |
| 010 | [Admin dashboard web](010-admin-dashboard-web.md) | P1 | L | 003, 005 (auth consistency) | TODO |
| 011 | [TOTP user-facing surface](011-totp-user-surface.md) | P2 | M | 010 (if web UI reuses dashboard) | TODO |
| 012 | [Multi-tenant admin CLI](012-multitenant-admin-cli.md) | P2 | M | 010 (shared API assumptions) | TODO |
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
