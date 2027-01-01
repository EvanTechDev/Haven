# 015 — Additional direction roadmap (beyond TOTP, admin CLI, backups, verifier)

**Executor instructions:** This is a **design/spike roadmap**, not a single build plan. Each item is grounded in repository evidence and records trade-offs, likely touchpoints, and a suggested first slice. Do not implement all items at once. If asked to execute a slice, first write a focused implementation plan (or treat the selected subsection as a spike) and confirm scope. Do not modify source based on this document alone unless a specific item is explicitly selected.

**Drift check:** No `.git` metadata available; verify cited evidence against live code/docs before starting any slice. Items may already have progressed or be intentionally rejected; re-vet with maintainers.

## Status

- Priority: P3 roadmap (multiple independent directions)
- Effort: varies (S–L)
- Risk: varies
- Depends on: core plans 001–014 for foundations noted per item
- Category: Direction / product & architecture
- Planned at: 2027-01-01 (no git metadata available)

## Already-planned direction items (for cross-reference)

Plans 010–014 cover the initial direction suggestions:
- 010 integrated admin dashboard web (status + multi-tenant management)
- 011 TOTP user-facing enrollment/recovery UI/CLI/docs
- 012 multi-tenant admin CLI
- 013 blob-inclusive manual backup/restore CLI
- 014 check.cirrus.earth verifier docs, JSON report/share, optional read-only CI CLI

The items below are additional grounded directions discovered during the audit, ordered roughly by leverage. Each includes evidence, trade-offs, effort estimate, and a suggested first slice. Maintainers should choose a subset; these are options, not commitments.

---

## 1. Admin audit log for destructive/security-sensitive actions

**Evidence:** Admin endpoints in `packages/pds/src/tenant-admin.ts` and Spaces admin in `packages/pds/src/spaces.ts` perform sensitive operations (delete account, reset password/TOTP, takedown/suspend, migrate, firehose reset, Spaces reset, KEM/PLC changes) with only `console`/response logging; operators have no timeline of who did what/when. `AccountDurableObject` and `TenantDirectoryDurableObject` already use SQLite tables; directory has account/token/tombstone/invite tables. Dashboard (010) and CLI (012) will make these actions easier to trigger, increasing need for accountability.

**Proposal:** Add an append-only admin audit table (directory DO for multi-tenant; account DO or Worker log for single-user) storing timestamp, action, target DID/handle, actor identifier (e.g. `admin-token`, `invite`, dashboard/CLI user-agent without storing secrets), outcome/status, and non-secret metadata (e.g. old/new enabled state, error code). Expose read-only paginated audit log endpoint (admin-guarded) and UI section in dashboard (010). Include retention/pruning policy and document that it is not tamper-proof without external log drain. Optionally emit structured JSON logs to Cloudflare Logpush/Observability for durable audit.

**Trade-offs/risks:** SQLite growth/retention; avoid logging tokens/passwords/invite codes/recovery keys/sealed configs/email maybe PII minimization; audit logging failures must not block critical recovery operations (decide best-effort vs fail-closed for destructive ops); multi-tenant directory already serializes writes; no multi-admin identity beyond shared ADMIN_TOKEN unless adding per-admin credentials (separate direction #9).

**Effort:** M (S for structured logs only). **First slice:** structured audit log lines for destructive admin routes with redaction helpers + tests; then directory audit table/UI.

---

## 2. Observability: structured logs, metrics endpoint, health details, error tracking

**Evidence:** PDS has `/xrpc/_health` (DO/directory check) and `/status` page, `console.error` scattered; multi-tenant listRepos resolves per account; logs in Workers observability (`wrangler.jsonc` enables observability). Operators lack metrics (request rates, error rates, DO RPC latency, firehose cursor/connections, blob storage usage, tenant counts). Monitor docs list only `pds status`, dashboard, Cloudflare logs. `server.checkAccountStatus` swallows errors to zeros (noted audit) hiding DO failures. Admin dashboard plan 010 may need cheap overview data; firehose status methods exist (`accountDO.getFirehoseStatus`, directory close/peer methods, `gg.mk.experimental.getFirehoseStatus` authenticated route).

**Proposal:** Standardize structured JSON logs for request lifecycle/auth failures/key operations with request IDs, route bucket, status, latency (redact headers/tokens/secrets); add opt-in metrics endpoint or Cloudflare Analytics Engine integration (bundle-friendly) plus overview API fields for firehose cursor/connections/DO storage estimates; fix `checkAccountStatus` to distinguish "not initialized" from real DO errors instead of swallowing all; document Cloudflare Workers Logs/Tracing/Alerting setup and health probe endpoint. Consider Sentry/OTel exporter as opt-in env/config, not default dependency.

**Trade-offs:** request logging can add cost/noise and PII; must never log Authorization headers, tokens, passwords, invite codes, space credentials, or query strings containing OAuth codes/request_uri; per-request DO stats add RPC cost; Analytics Engine binding requires template/wrangler changes (make optional). **Effort:** M. **First slice:** structured logger with redaction + audit events (item #1), fix error swallowing in `checkAccountStatus`, document log metrics/alerts; do not add heavy SDK.

---

## 3. Email abstraction for verification/notifications and account recovery

**Evidence:** `EMAIL` env exists; `updateEmail`/`requestEmailConfirmation`/`requestEmailUpdate` handlers are stubs (single-user: email always confirmed/no token needed; `server.ts` email routes return trivial `{}`/`{tokenRequired:false}`) and multi-tenant creates accounts with optional email and directory email index, but no email sending/verification flow is implemented. Password reset is operator/admin-only; TOTP recovery admin reset; account migration/email verification in atproto relies on email codes for some flows. Docs may imply email support but code lacks provider.

**Proposal:** Define optional `EmailSender` interface (e.g. Cloudflare Email Workers binding / Resend / SMTP via HTTP provider) configured through env/bindings, with no default sending. Implement flows: email verification/update for multi-tenant (token/codes with expiry), optional password-reset email for operators/users (careful account takeover), invite delivery, migration notifications; queue/retry via Cloudflare Queues/service or direct async with failure logging; rate limits; templates plain text; never leak whether email exists where inappropriate. If unbundled, at minimum make stubs/docs honest and add email confirmation state only when provider configured.

**Trade-offs:** spam/compliance (sender domain/DKIM/SPF), secrets/API keys, abuse/rate limiting, increased attack surface and complexity; changes protocol behavior (atproto email confirmation expectations) and tests need fake provider. **Effort:** M–L. **First slice:** abstraction + fake/no-op provider + honest docs and tests for stub responses; then one flow (admin-triggered invite email) behind env flag.

---

## 4. Invite/onboarding member portal (beyond admin dashboard)

**Evidence:** Multi-tenant onboarding is invite-based; admin creates invite token, shares out-of-band; invitee needs CLI/curl (`docs/operate/multi-tenant.md`) or standard app client hitting `createAccount`; DNS TXT verification and recoveryKey handling are manual/operator-heavy; plan 004 makes standard createAccount require DNS verification too. **Invite-only + no public signup is a deliberate policy**; do not build public registration. `createAccount` standard returns recoveryKey non-standard field; plugins/apps won't handle it.

**Proposal:** Add a lightweight, invite-scoped web onboarding page (`/invite/<token>` or form token entry) hosted by PDS: validates invite (redacted lookup? server creates account), guides handle choice/password rules, creates PLC account in disabled/pending state, shows recoveryKey once with instructions/warning, shows DNS TXT record to create and polls/executes handle verification when available (admin-triggered or automated verification check endpoint with rate limits), then shows next steps (login/app setup). Link invited users directly instead of pasting admin-only guide. If DNS verification can be checked safely after user sets TXT, allow verify-handle through a token-bound endpoint rather than requiring admin action (decide security: invite holder owns account, DNS proof validates handle; admin approval may still be desired). Ensure no invite enumeration, rate limiting, CSP, no secrets in URL/logs beyond token (use POST/consume token, avoid referrer leakage via Referrer-Policy/no-store), token single-use/expiry. Optionally include TOTP enrollment step after activation.

**Trade-offs:** expands public-facing attack surface/abuse; token in URL may leak via history/logs/referrer (design hash/POST exchange, no-referrer, one-time); still no public signup; adds UI maintenance. **Effort:** M–L. **First slice:** invite-token landing page with password/handle form + one-time recoveryKey + DNS instructions (no auto-verify; admin still verifies) guarded by invite validity; tests/rate limits/CSP. Do after 010 shell/CSP patterns and 004 DNS semantics.

---

## 5. Scheduled/automatic encrypted R2 snapshots + restore drills

**Evidence:** Plan 013 adds manual backup/restore CLI; deploy docs mention Cloudflare Durable Objects/R2 and backups only via manual CAR; tenants' repos in DO SQLite, blobs in R2; no Cron Triggers in template/wrangler for snapshots. Data sovereignty promise; R2 durable but operator mistakes/takedown/deletion need point-in-time copies.

**Proposal:** Add opt-in scheduled Worker Cron Trigger (or separate maintenance Worker/Job) that exports repo CAR + blob list to a configured R2 backup bucket/prefix with manifest, retention policy (daily/weekly keep N), optional client-side encryption key from secret (age/XChaCha or WebCrypto AES-GCM streaming caveats), alerting on failure, and documented restore drill using plan 013 format or compatible tooling. For multi-tenant, schedule directory-list iteration with bounded batches and checkpointing (avoid CPU/subrequest limits; consider Queues/Workflows/Durable Object alarm-driven incremental exports). Start single-user/manual trigger endpoint or CLI `backup --upload` rather than fully automatic. Must avoid locking/blocking live DO for large exports (use existing CAR export snapshot behavior; verify DO consistency/CPU).

**Trade-offs:** R2 storage/egress cost, double storage, encryption key management risk (losing key loses backups; storing key next to backup defeats purpose), Cron/worker CPU limits for large repos/multi-tenant, retention/pruning safety. **Effort:** L. **First slice:** CLI upload-to-R2 option using existing AWS/S3 API? Workers S3 not needed: add operator-side script/CLI `--r2`? Simpler: document Cron Worker/Queue pattern + add optional template backup bucket binding/commented config only if selected. Don't overpromise before 013 lands.

---

## 6. Published read-only verification CLI + GitHub Action for CI

**Evidence:** Plan 014 may add a CLI spike; `@getcirrus/space-conformance` already shows published CLI suite pattern; `apps/check` runs checks only in browser; hosting providers/self-hosters want reproducible verification in CI/PR/deploy. Repeated user questions about PDS conformance could be answered by CLI. Read-only anonymous checks can run without credentials; write/firehose checks require special setup/opt-in. 

**Proposal:** Extract runtime-agnostic read-only checks (identity/DID doc/handle resolution/describeServer/OAuth metadata/repo/blob read/Spaces conformance) into a published package/CLI (possibly reuse `@getcirrus/space-conformance` package size or a new `@getcirrus/conformance`/`@getcirrus/check-cli`) with stable JSON output and exit codes; add GitHub Action/workflow snippet (optionally publish action wrapper); share catalog with web verifier. Keep write probes behind explicit flags and never default in CI. Publish README/examples and version compatibility policy. Document that passing checks is not a security certification.

**Trade-offs:** maintaining second runtime/package, network-dependent tests in CI can be flaky (retries/timeouts), check coverage drift vs web verifier, publishing/versioning overhead, rate limits/abuse if everyone points at public servers. **Effort:** M. **First slice:** extract pure read-only checks + CLI in a workspace package with mocked unit tests, publish beta; web SPA reuses catalog if bundle allows. Coordinate with 014 (avoid duplicate work).

---

## 7. Spaces ecosystem documentation, examples, and conformance integration

**Evidence:** `packages/spaces` and `space-conformance` lacked READMEs (plan 007 adds); Spaces is beta/alpha with `plans/in-progress/spaces.md`, `spaces-spec.md`, `todo/standalone-space-host.md`; no examples in docs for third-party space hosts/apps; conformance suite exists and `space-conformance-matrix` private harness exists but no public matrix/report; spaces access-control-only/no encryption documented decisions. Host/app developers need guidance on host contract, authorization flows, managed/personal/member spaces, running conformance, migration/compat between versions. Spaces admin `getSpacesStatus` performance/N+1 similar to listRepos (bounded parallelism follow-up).

**Proposal:** Add docs guides: "Building a space host", "Space app authorization/credentials", "Running space-conformance", "Spaces compatibility matrix" (publish matrix results/version table from conformance suite); create minimal example host/app or integration test fixture; document operational caveats (alpha resets, no confidentiality at rest, backups exclude Spaces? plan 013 limitation) and upgrade/migration guidance; improve `getSpacesStatus` performance with bounded concurrency (plan 009 follow-up) and expose per-space stats carefully; consider publishing conformance matrix results page via check.cirrus.earth. 

**Trade-offs:** alpha instability means docs churn; avoid overpromising production readiness; examples add maintenance; compatibility matrix needs automation. **Effort:** M–L (docs+examples M; host examples maybe separate). **First slice:** READMEs (007) + 2-3 concise docs guides + run/publish conformance matrix README/results; bounded parallel spaces status if profiled.

---

## 8. Quotas, rate limits, and abuse controls for multi-tenant hosting

**Evidence:** Rate limiting is per-isolate in-memory fixed window (`packages/pds/src/rate-limit.ts`, keyed bucket:IP, bounded map; no global/distributed limit; no IP => unlimited in local/tests); configurable blob limits `BLOB_UPLOAD_LIMIT_BYTES`, `BLOB_QUOTA_BYTES`; no per-tenant storage/request quotas, signup/invite rate limits beyond admin bucket, firehose sockets per tenant, email abuse (no email). Multi-tenant operators may need fair-use quotas; Spaces alpha resets; R2 usage/cost. Plans 010/012 add more admin actions but not quotas. 

**Proposal:** Define quota policy and implementation: per-tenant blob quota enforcement check (verify existing `BLOB_QUOTA_BYTES` is global vs per-account; implement per-tenant R2 prefix usage tracking/counters or R2 list checks with caching), per-tenant request/write rates (Cloudflare Rate Limiting / Durable Object token bucket with configurable limits) layered over existing IP limits, invite creation/redemption throttles, firehose connection caps, storage usage reporting in admin dashboard/overview, invitation of more tenants controlled by admin (already invite-only). Avoid trusting CF-Connecting-IP only; consider Durable Object rate limiter for critical admin/login globally if desired (cost/latency trade-off). Document Cloudflare WAF/rate limiting recommendations for public endpoints.

**Trade-offs:** distributed rate limiting adds DO RPC/latency/cost; counters need consistency/cleanup; quota calculation over R2 can be expensive (use counters/queue or periodic reconciliation); avoid breaking single-user expected behavior; configurable limits/env vars need validation. **Effort:** M–L. **First slice:** audit/document existing `BLOB_QUOTA_BYTES` semantics (fix docs), add per-tenant usage stats to admin overview using cheap counters if available; then DO-backed limiter for login/OAuth/admin endpoints optional. Ensure tests for limit enforcement.

---

## 9. OAuth account/app security center: session & app-password management UI + client visibility

**Evidence:** Backend supports sessions (access/refresh with sid/family revocation; `deleteSession` revokes family), app passwords (list/create/revoke with granular scopes; CLI `app-password` exists), passkeys (CLI + registration page), TOTP (plan 011 adds surface). No web UI lets account owners see active sessions, revoke individual sessions, manage app passwords/passkeys/2FA, see OAuth-authorized apps; dashboard 010 is operator-admin token console, not user account login. Users self-hosters may rely on CLI; convenience/security improved by account security page. OAuth provider supports client metadata/grants; no in-app client management/revocation UI beyond token refresh family.

**Proposal:** Add authenticated personal security settings page (server-rendered/JS, password+TOTP login with session token in sessionStorage or short-lived browser session, strict CSP; no cookies ideally or secure HttpOnly cookie with CSRF if better UX): list sessions (device/user-agent? if stored; sid/created/last-used/app password name—check AccountStore schema), revoke session family; list/create/revoke app passwords with scopes; list/delete passkeys; TOTP enrollment/backup codes (011); show OAuth grants/tokens maybe revoke via existing revoke endpoint; show account email/status (no admin operations). Integrate with existing account management endpoints rather than new server APIs if possible (`listAppPasswords/createAppPassword/revokeAppPassword`, passkey list/delete, TOTP routes, deleteSession). Add tests and docs. Keep admin console separate.

**Trade-offs:** browser session handling security (XSS risk with sessionStorage vs HttpOnly cookie/CSRF; strict CSP/no external scripts essential), UX for local clients, access password/TOTP login in browser; duplication with CLI; account deletion/email flows maybe add later. **Effort:** M. **First slice:** read-only sessions/app password/passkey/TOTP status lists + app password create/revoke + session revoke with existing endpoints; reuse CSP/UI patterns from 010/011 and server route tests. Never expose actual app password after creation except one-time response; no secrets in localStorage.

---

## 10. Security automation & supply-chain hardening

**Evidence:** Dependency drift (jose/@atproto/toolchains, plan 008); no `bun audit`/Dependabot/Renovate config seen; no CodeQL/actionlint/secret scanning config in `.github/workflows`; workflows malformed (plan 001); admin token/static AUTH_TOKEN shared (by design simple auth); CSP/security headers exist for passkey/admin pages but not global? (CORS `*` intended for XRPC; HTML routes passkey have CSP; status/home no CSP? verify headers); no automated dependency/duplicate check; e2e fixture `.dev.vars` test-only; security policy/SECURITY.md maybe missing (check root); no fuzz tests for parsers/CBOR/importRepo/Spaces credential verification; rate limiting per isolate (item #8). 

**Proposal:** Add Renovate/Dependabot grouped config for workspace/toolchains (and duplicate-version guard from plan 008), CI `bun audit`/`bun pm audit` (or OSV scanner) with failure policy for high/critical, CodeQL or Semgrep lightweight SAST for TS, actionlint workflow lint, secret scanning enablement docs, Dependabot alerts, SECURITY.md vulnerability disclosure policy, security headers middleware for HTML responses (CSP on status/home/passkey/admin/oauth consent; ensure OAuth consent allows required inline/styles or uses externals/nonces), fuzz/property tests for repo/CAR validation and Spaces auth/attestation (using fast-check or hand fixtures), dependency pinning/trustedDependencies review (`bunfig`), branch protection docs. Also look at `AUTH_TOKEN` comparison (`token === c.env.AUTH_TOKEN` in auth middleware—check constant-time? less important for high-entropy secret but align with timing-safe helper?) and admin token constant-time consistency (005). 

**Trade-offs:** Renovate PR noise; audit tools can require network/paid scanners; CodeQL TS support limitations/cost on private repos; CSP rollout can break UI/client API HTML pages (CORS API unaffected); fuzz tests maintenance. **Effort:** S–M (CI/deps/config), M+ for fuzzing/CSP. **First slice:** Renovate/Dependabot config + CI audit/actionlint + SECURITY.md + timing-safe token helper audit; CSP headers for newly added admin/security HTML; fuzz target for `readCarWithRoot`/repo import if feasible.

---

## Prioritization suggestion

If picking more work after plans 001–014, high leverage order:
1. **Item 1 audit log + Item 2 observability** (operators need visibility/accountability; complements dashboard/CLI; mostly S–M with minimal attack surface).
2. **Item 10 security automation + Item 8 quota semantics/usage stats** (foundational safety; mostly CI/config and counter work; protects multi-tenant hosting).
3. **Item 9 personal security center** (builds on 010/011 UI and existing endpoints; high user value).
4. **Item 4 invite onboarding portal** (improves the weakest multi-tenant onboarding step; moderate security design needed with tokens/DNS).
5. **Item 6/7 ecosystem docs + CLI** (community growth; coordinate with 014/007).
6. **Item 3 email abstraction** and **Item 5 scheduled snapshots** (larger operational projects with external dependencies/cost; decide based on operator needs).

## Explicitly rejected/held directions (do not pursue without product change)

- **Public self-service signup**: multi-tenant design is invite-only; admin/migration invite tokens and protected provisioning are deliberate. Revisit only if spammers/abuse controls, verification, quotas designed.
- **Encryption at rest for Spaces beta**: documented alpha tradeoff (access control only, no confidentiality); revisit when Spaces graduates.
- **Complex plugin system / arbitrary Worker bindings for Spaces**: `plans/todo/standalone-space-host.md` already tracks standalone host; don't conflate with PDS runtime.
- **Per-user admin RBAC / multi-admin accounts**: current shared `ADMIN_TOKEN` simple operator model is deliberate in single-user/experimental multi-tenant; adding identity/RBAC needs product security design (could be separate feature after audit log).
- **Heavy third-party frontend framework/CDN for admin UI**: avoid supply-chain/CSP/bundle bloat; vanilla self-hosted assets fit existing patterns.
- **Replacing `@atcute` with `@atproto` for new protocol helpers**: AGENTS.md prefers @atcute except repo/crypto internals.

## How to execute a selected slice

1. Confirm which item/slice with maintainers and any dependencies (e.g. 010 shell/CSP before item 9 UI).
2. Write a focused self-contained plan (following `advisor-plans/` template) with exact files/lines, tests, commands, and scope boundaries; treat this roadmap doc as background not a build order.
3. Implement behind flags/opt-in where external services/cost exist (email provider, R2 snapshots, metrics exporters).
4. Verify with `bun run build`, `bun run check`, `bun run test`, `bun run typecheck`, `bun run lint`, `bun run format:check`, `bun run knip`, plus new tests/docs builds.
