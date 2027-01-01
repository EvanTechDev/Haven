# 010 — Add an integrated web admin dashboard for status and multi-tenant management

**Executor instructions:** Self-contained feature plan. Verify live PDS routes/admin APIs/UI conventions match Current state; STOP if materially different. Build a framework-free, CSP-hardened admin console served by the PDS Worker (no new deployment target, no external CDN, no cookies). Only edit files in Scope. Add tests and docs. Do not weaken authentication: admin token checking must remain timing-safe/constant-time and session checks liveness-safe.

**Drift check:** No `.git` metadata available; compare `packages/pds/src/index.ts` middleware/admin mounts/routes, `tenant-admin.ts` route payloads/auth, `tenant-directory.ts` `listAccounts()` shape, `spaces.ts` admin routes, `dashboard.ts`/`passkey-ui.ts` HTML/CSP patterns, and template config with Current state before editing.

## Status

- Priority: P1 (user-requested)
- Effort: L
- Risk: MED (new admin attack surface, one-time secrets, destructive actions)
- Depends on: 003 (OAuth safety), 005 (spaces admin auth consistency); benefits from 004/009
- Category: Direction / feature / security / UX
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

Operators currently have no browser UI to view PDS status or manage multi-tenant accounts. Multi-tenant administration requires hand-calling `/admin/*` endpoints with `curl` and `ADMIN_TOKEN` (see operations guide), manually handling one-time invite/recovery/auth tokens, and remembering destructive payloads. Single-user mode only has the static `/status` HTML page with basic info. There is no unified place to see health, tenant counts/status, Spaces status, or perform invite/account/TOTP/takedown/delete/firehose actions safely.

This plan adds an integrated admin dashboard served by the PDS Worker at `/admin` (and `/admin/`), using existing admin endpoints where possible plus one read-only overview endpoint. It must be safe by design: no cookies or CSRF surface, token kept only in sessionStorage, strict CSP, no untrusted HTML injection, explicit confirmation for destructive actions, and one-time secrets shown once and never persisted/logged.

## Current state

### PDS Worker and middleware

`packages/pds/src/index.ts`:
- Hono app with global CORS (origin `*`), rate-limit/body-limit middleware, DID/health/home/status routes, XRPC routes, passkey pages, OAuth routes, Spaces routes, proxy catch-all.
- When `env.MULTI_TENANT === "true"` (module-evaluation-time env check, line ~257): `app.route("/", createTenantAdminApp());` then a catch-all middleware that **skips all `/admin/` paths** (`if (c.req.path.startsWith("/admin/")) return next();`) and otherwise resolves tenant/fails closed for authenticated requests.
- `GET /status` single-user renders HTML `renderDashboard(...)` from `packages/pds/src/dashboard.ts`; multi-tenant returns JSON `{status, version, multiTenant: true}`.
- Existing server-rendered HTML/CSP patterns: `packages/pds/src/dashboard.ts`, `passkey-ui.ts` / passkey pages using `renderPasskeyRegistrationPage`, `getPasskeyUiCsp()`, `PASSKEY_ERROR_CSP` (read these files to copy CSP/escaping conventions).
- Admin app only mounts when `MULTI_TENANT=true`; single-user has no `/admin/*` API. We can still serve an admin dashboard page in both modes: in multi-tenant it uses `/admin/*`; in single-user it shows read-only status and explains tenant management is only available in multi-tenant mode (or optionally add a small `/admin/overview` for both modes guarded by existing token/session appropriately; keep simple in v1).

### Tenant admin routes (all under createTenantAdminApp in `tenant-admin.ts`)

Auth: `isAdmin(request, env)` compares `Authorization: Bearer <token>` timing-safe to `env.ADMIN_TOKEN` (required >=32 chars in multi-tenant env validation). **Every admin route except two intentionally invite-only routes** checks `isAdmin`. Do NOT add admin token guard to create/migrate; UI treats their invite token as the credential and doesn't require ADMIN_TOKEN for those two forms (still can require dashboard unlock for convenience? Better UI can allow running them while locked with invite code? To avoid confusion and match API, keep dashboard unlock for admin routes; for invite-only create/migrate, either allow with invite token without admin token but that exposes forms before unlock; simplest: require unlock to enter dashboard, and when calling create/migrate send only invite payload—not admin Authorization needed—but if unlocked including Authorization is harmless? Server ignores it. Ensure tests verify invite-only behavior still works without ADMIN_TOKEN.)

Route summary (verify exact bodies/response status in `tenant-admin.ts`):
- `POST /admin/invites` — body `{did?, expiresInDays?}` (1–30, default 7) → `{invite, expiresAt}` (one-time secret).
- `GET /admin/accounts` — `{accounts}` from `directory.listAccounts()` (executor inspect shape: likely did/handle/enabled/email; may include createdAt/config? Do not expose sealed config).
- `GET /admin/accounts/kem?did=` — returns `{did, handle, kemPublicKeyMultibase, kemDidKey}` or errors.
- `POST /admin/accounts/publish-kem` — body `{did, current?: {cid, operation}}` → published/alreadyPublished/operation; may 502.
- `POST /admin/accounts/update-plc-endpoint` — body `{did, endpoint}` → idempotent PLC update result.
- `POST /admin/accounts/delete` — body `{did}` → `{deleted, blobsDeleted}` (destructive).
- `POST /admin/accounts/reset-password` — body `{did, password}` (>=12 chars <=72 bytes; UI can generate strong password or let operator enter) → `{did, reset: true}`; rotates authToken/sessions.
- `POST /admin/accounts/reset-totp` — body `{did}` → `{did, totpReset: true}`.
- `POST /admin/accounts/takedown` — body `{did, status: "takendown"|"suspended"|null}` → `{did, status, active}`; revokes sessions when set.
- `POST /admin/firehose/reset` — no body → `{closed}` (destructive-ish operational).
- `POST /admin/accounts/create` — **invite-only** body `{invite, handle, password}` → `{did, handle, recoveryKey, message}` (one-time recoveryKey; account inactive until DNS verify).
- `POST /admin/accounts/create-did-web` — admin body `{invite, handle, password}` → did/handle/message.
- `POST /admin/accounts/migrate` — **invite-only** body `{invite, did (did:plc), handle, password}` → `{did, handle, authToken, pdsHostname, message}` (one-time authToken; DNS TXT required).
- `POST /admin/accounts/verify-handle` — admin body `{did}` → enables after DNS TXT verification; errors HandleVerificationFailed/PlcEndpointMismatch.

`packages/pds/src/tenant-directory.ts` `listAccounts()` (~line 648): inspect exact returned fields and ordering; do not leak sealed config/authToken/password hash to UI.

### Spaces admin

`packages/pds/src/spaces.ts` `createSpacesAdminApp` mounted in `index.ts` only when `SPACES`/`SPACES_INDEX` bindings exist, at `/xrpc/gg.mk.experimental.getSpacesStatus` and `/xrpc/gg.mk.experimental.spacesReset`. Auth via `requireOperator`: multi-tenant requires Bearer `env.ADMIN_TOKEN` (plain `===` today; plan 005 makes it constant-time); single-user accepts `AUTH_TOKEN` or non-apf session JWT (liveness check in 005). In multi-tenant, middleware resolves tenant from `?did=`, so status/reset calls require a tenant DID query param and tenant to resolve.

`getSpacesStatus` lists spaces (limit 500) and fans out `rpcStatus` per space; `spacesReset` resets index/DOs/blob prefix (destructive). Dashboard should show Spaces status only when status endpoint is available (Spaces bindings present and, in multi-tenant, operator selects/view a tenant? Spaces in Cirrus are per-tenant; global admin token plus `?did=<tenantDid>` fetches that tenant's Spaces status). UI: allow entering/selecting tenant DID for spaces status, or per-row "Spaces" action; reset requires typed confirmation.

### Existing UI/asset conventions

- `packages/pds` has no frontend framework; `dashboard.ts` renders server HTML/CSS strings, `passkey-ui.ts` renders registration pages with CSP.
- `packages/create-pds/templates/pds-worker/wrangler.jsonc` has no assets binding; default template does not serve static asset directories. To avoid requiring template/wrangler changes for every deploy, serve the admin HTML/CSS/JS from Worker code (inline `<style>` and `<script>` with CSP nonce/hash generated per request, or external `/admin/assets/app.js|css` routes served from TS constants). Avoid adding a client build step/bundler to pds package.
- Hono responses can set headers via `c.html(html, status, headers)` / `new Response`. Copy CSP safety patterns from passkey UI.
- PDS package tests use Vitest with Cloudflare Workers pool; test route handlers through app `fetch` with mocked auth/env/directory/DO bindings. Existing test patterns: `packages/pds/test/xrpc.test.ts`, `tenant-isolation.test.ts`, `tenant-features.test.ts`, `passkey.test.ts`, `spaces-adapter.test.ts`.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build PDS | `bun run --filter @getcirrus/pds build` (or root build) |
| PDS unit tests | `bun run --filter @getcirrus/pds test:unit` |
| PDS CLI tests | `bun run --filter @getcirrus/pds test:cli` |
| All tests | `bun run test` |

## Scope

In scope:
- New `packages/pds/src/admin-dashboard.ts` (or `src/admin/` small module) exporting route handlers/app or helper that registers admin UI routes
- `packages/pds/src/index.ts` (mount dashboard routes; add `/admin/overview` endpoint in admin app or dashboard module)
- `packages/pds/src/tenant-admin.ts` (optional admin-guarded overview endpoint; ensure CORS/auth for `/admin/*` UI requests; add only minimal helpers)
- `packages/pds/src/spaces.ts` only if needed to expose/shape spaces status for UI or share auth check; prefer consume existing endpoints
- `packages/pds/src/types.ts` only if adding optional config flags (avoid unless necessary)
- Tests in `packages/pds/test/admin-dashboard.test.ts` (new) and updates to existing auth tests if needed
- `docs/src/content/docs/operate/admin-dashboard.md` (new) + docs sidebar `docs/astro.config.mjs` entry; links from `operate/multi-tenant.md`, `operate/monitor.md`, `packages/pds/README.md`, template README (coordinate with 007)
- Optional template/docs note if dashboard works in single-user too

Out of scope:
- Public user-facing account portal, self-service signup, OAuth client management UI
- Changing invite-only auth semantics of `/admin/accounts/create` / `migrate`
- Adding a separate Pages app/worker deployment or external CDN/framework
- Full i18n/theme system
- OAuth/passkey login UI redesign
- Backup/restore UI (plan 013 may add CLI; dashboard can link later)

## Git workflow

If git exists, branch `advisor/010-admin-dashboard-web`; commit server routes, UI, tests, docs separately. Do not push/PR. No `.git` here.

## Design and security requirements

### Routes and mode behavior

- `GET /admin` and `GET /admin/` serve the dashboard SPA/HTML shell. Mount before/independent of `MULTI_TENANT` check so single-user can load it too; ensure `/admin/*` paths are never tenant-resolved as XRPC and do not collide with `createTenantAdminApp` API routes (API routes take precedence in Hono registration order; register dashboard GET routes without swallowing `/admin/accounts` POST/GET JSON API). **Do not** add a catch-all `/admin/*` middleware that intercepts API routes; either serve the shell only on exact `/admin` and `/admin/` paths, with assets under `/admin/assets/*`, or check method/path carefully. The multi-tenant middleware already skips `/admin/` for auth token resolution; preserve that.
- `GET /admin/assets/app.css`, `GET /admin/assets/app.js` (or single-document inline with per-request CSP nonce/hash; external routes simpler for CSP `script-src 'self'`; cache headers e.g. `Cache-Control: no-cache` or short max-age, no secrets). If serving from TS string constants, escape nothing dynamic in JS/CSS; reference external assets. No external fonts/scripts/images; inline SVG icons okay with CSP img-src data/'self' if needed.
- New admin-guarded JSON endpoint `GET /admin/overview` (in `createTenantAdminApp` or admin dashboard app, mounted only when multi-tenant; must check `isAdmin` exactly like other routes) returning aggregate read-only status:
  - `version` (PDS version), `multiTenant: true`, `pdsHostname` (non-secret), `spacesEnabled`/bindings presence (`spaces: {enabled, bindingsPresent}`), account counts `{total, enabled, disabled}` (from directory), maybe `firehose` status if available cheaply (check directory/firehose methods; if not cheap/available, omit or return minimal `{available:false}` without lying). Inspect directory methods; do not call expensive per-account status loops. Keep response strictly JSON and no secrets (`ADMIN_TOKEN`, tenant configs, auth tokens, password hashes, sealed config).
  - For single-user mode `/admin/overview` could return read-only `{version, multiTenant:false, handle?, did?, spacesEnabled}` without auth? That leaks handle/DID already public on homepage/DID doc; but better guard with admin token? Single-user has AUTH_TOKEN not ADMIN_TOKEN; avoid new auth surface. Simpler: single-user dashboard shell calls public `/status`/`/xrpc/_health` or receives embed config from server-rendered page (hostname, did, handle, version, spacesEnabled—all public) and shows "Management requires MULTI_TENANT=true with ADMIN_TOKEN". No new admin API in single-user. Multi-tenant login screen calls `/admin/overview` with admin token to verify unlock.
- All `/admin/*` API responses should set `Cache-Control: no-store` (at least for accounts/overview/one-time secrets) to prevent browser/proxy caching of sensitive data. Consider adding `Cache-Control: no-store` to admin API routes in `tenant-admin.ts` globally (Hono middleware in admin app) and dashboard responses; tests should assert for one-time secret responses if added.
- Security headers on dashboard HTML/assets: `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'` (adjust if inline style/script used; if nonce used, include nonce and `'strict-dynamic'` appropriately; simplest: no inline script/style at all using external asset routes). Also `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Permissions-Policy` minimal. Tests assert CSP present and no `unsafe-inline` if avoidable.
- No cookies, no localStorage/sessionStorage for secrets except ADMIN_TOKEN in `sessionStorage` (or in-memory only with optional "remember for tab" checkbox using sessionStorage; default sessionStorage is acceptable per requirement; clear on logout). Never store ADMIN_TOKEN, invite codes, recoveryKey, authToken, or passwords in localStorage, URL, logs, or error messages. One-time secrets live only in JS memory for the current modal and clear on dismiss; show copy button; warn "shown once".
- All dynamic text rendered via `textContent`/DOM createElement (never `innerHTML` with API/operator values). If templates use HTML strings, escape strictly; prefer DOM APIs for tables/modals. Account fields (handle, DID, email) are untrusted input—test XSS payload in handle/email renders as text.
- Auth/API helper: fetch `/admin/...` with `Authorization: Bearer <token>`, `Accept: application/json`, JSON body; on 401/403 clear token/session view and return to unlock screen with message (avoid infinite loops). Handle network errors distinctly. Disable buttons during in-flight requests to prevent double submits; show loading states.
- Destructive actions require explicit typed confirmation: delete account requires typing the target DID (or exact confirmation phrase including DID); takedown maybe confirm; spaces reset requires typing `RESET` and shows target tenant DID/space count; firehose reset requires confirmation; disable destructive buttons until confirmation matches. Never auto-confirm via default browser `confirm()` only? Using custom modal with typed input is better; `confirm()` fallback acceptable but typed is required by this plan.
- Password reset UI: either operator enters new password (min 12 chars, <=72 bytes validation mirrored client-side; server validates) or "generate strong password" button using `crypto.getRandomValues`, displayed once with copy + warning; do not log. Reset returns no secret password (server receives password), but show confirmation that sessions/authToken were rotated.
- Create account forms distinguish invite-only vs admin endpoints if needed. Since dashboard requires ADMIN_TOKEN to unlock, calling invite-only endpoints with Authorization header is ignored server-side; do not gate them on admin token client-side beyond unlock; document that invite token alone authorizes those two API routes and dashboard just packages the form. Handle returned one-time recoveryKey/authToken in a modal shown once.
- Verify-handle action available for disabled accounts; display DNS instructions `_atproto.<handle>` TXT `did=<did>`.
- Accounts table shows DID, handle, enabled/disabled, email if present, status (takedown/suspended if available from listAccounts or optional status call—inspect fields; do not fetch per-account status for all accounts if expensive; can offer row action to fetch KEM/status individually). Filters by text (DID/handle/email) and enabled state; refresh button; empty states.
- Overview/status page shows version, mode (single-user vs multi-tenant), hostname, Spaces enabled/bindings, account counts, quick links/actions; health indicator from model response (no extra secret).
- Optional: tenant selector in Spaces panel uses account list DIDs or manual DID input; call `/xrpc/gg.mk.experimental.getSpacesStatus?did=<did>` with admin Bearer token, render space list/status; reset button calls `spacesReset?did=...` with confirmation. Handle 400/401/503 gracefully (bindings missing). Note in single-user mode Spaces endpoints accept AUTH_TOKEN or session, not ADMIN_TOKEN; dashboard single-user is read-only status, so do not expose spaces calls there.
- Accessibility: semantic headings, labels for inputs, buttons; focus management for modal (focus dialog, Escape closes, trap focus optional but recommended); status/error regions `role="status"`/`alert`; keyboard usable; sufficient contrast in CSS; responsive layout for mobile.

### UI structure (single-page shell)

Suggested simple sections/tabs in `/admin/assets/app.js`:
1. **Unlock screen**: password input (ADMIN_TOKEN), unlock button; calls `GET /admin/overview` with Bearer token; on 200 stores token in sessionStorage, shows dashboard; on 401 error. If multi-tenant false (overview endpoint absent/404), show status-only single-user view with message management requires multi-tenant; note unlock may not apply in single-user—server shell can embed mode/server config so single-user view renders immediately without token; in multi-tenant show unlock first.
2. **Overview**: status cards (version, mode, accounts total/enabled/disabled, spaces, bindings), refresh.
3. **Accounts**: search/filter, table, actions (Verify handle, Reset TOTP, Takedown/Restore/Suspend, Reset password, Publish KEM/Update PLC endpoint optionally via prompt/modal, Delete with typed DID). After action refresh list; display result message; one-time info modal where relevant.
4. **Invites & Create**: create invite (expiry days, optional DID restriction) → show invite once; create invited account (invite, handle, password) → recoveryKey once; create did:web (invite, handle, password); migrate account (invite, did:plc, handle, password) → authToken once; verify-handle instructions.
5. **Operations**: firehose reset with confirm; Spaces status/reset for selected tenant DID if enabled/bindings.
6. **Logout** button clears token/session memory and reloads unlock.

CSS: clean, dense operator console (system font stack, dark/light via CSS vars or simple light neutral), no branding overload; responsive table scroll; modal/dialog styling; status pills.

## Steps

### 1. Inspect exact API contracts and existing CSP/UI helpers

Read `tenant-admin.ts` all route bodies/responses, `tenant-directory.ts` `listAccounts()` fields, `dashboard.ts`, passkey UI CSP helpers (`getPasskeyUiCsp`, error page), `spaces.ts` admin status/reset response shape. Record exact field names in implementation and tests. Inspect Hono app mounting order to avoid route conflicts with `createTenantAdminApp`.

**Verify:** note any contract differences from plan Current state; STOP if admin auth model/routes differ substantially.

### 2. Add `GET /admin/overview` and no-store headers

In `tenant-admin.ts` (or admin app), add admin-guarded `GET /admin/overview` returning non-secret aggregates described above. Check `isAdmin` first. Derive counts from `directory.listAccounts()` (or a directory count method if trivial; avoid N+1). Include `version` imported consistently with index/dashboard (check how version is obtained in index/dashboard; reuse without duplicating hardcoded mismatch). Include bindings presence booleans based on env (`Boolean(env.SPACES && env.SPACES_INDEX)`, `env.SPACES_ENABLED === "true"`), multiTenant true. Ensure JSON errors don't leak internals.

Add `Cache-Control: no-store` for admin JSON routes (middleware in `createTenantAdminApp` before routes setting header after next? Hono middleware `await next(); c.header("Cache-Control","no-store")` or set before; ensure all responses incl. errors have it). Do not break existing admin API tests expecting exact headers? Adding header is safe; verify.

**Verify:** tests for 401 without/with wrong token, 200 shape with valid token, no secrets/keys in JSON, no-store header.

### 3. Implement dashboard routes and assets in `packages/pds/src/admin-dashboard.ts`

Export a function to register routes on the Hono app (or a Hono sub-app) for:
- `GET /admin` and `/admin/`: serve HTML shell with strict CSP header (external self script/css, no inline), `Cache-Control: no-store` for HTML (or no-cache), security headers. Include only non-sensitive mode config in HTML via data attributes or a small JSON script? CSP `script-src 'self'` disallows inline JSON? `<script type="application/json">` still blocked by CSP? Inline script blocked; instead embed mode in `<meta name="cirrus-admin-mode" content="multi-tenant|single-user">` and public DID/handle/version via meta tags or have JS fetch public `/xrpc/_health` + `/status` for single-user; for multi-tenant shell always unlock first and fetch `/admin/overview`. Avoid inline JS. HTML can include `<meta name="cirrus-multi-tenant" content="true">`.
- `GET /admin/assets/app.js`, `GET /admin/assets/app.css`: serve TS template string constants with correct `Content-Type` (`text/javascript; charset=utf-8`, `text/css; charset=utf-8`), CSP compatible, `Cache-Control: public, max-age=0, must-revalidate` or no-cache; no user input interpolation.
- Register in `index.ts` so routes available in both modes. Ensure route order: Hono registration order—`createTenantAdminApp()` is mounted only in multi-tenant before catch-all XRPC; dashboard routes mounted near top/before tenant middleware? `/admin/` middleware skip means any `/admin` handler registered anywhere runs after skip; place dashboard registration before `createTenantAdminApp` or after (paths distinct: `/admin` GET shell vs `/admin/accounts` etc.). Check Hono route matching for `/admin` vs `/admin/accounts`: exact routes don't conflict. Ensure unauthenticated `GET /admin` is okay (serves shell only, no data).

Implement app.js carefully:
- State: token (sessionStorage), unlocked flag, accounts array, overview, active tab, modal.
- API wrapper using fetch with JSON, Authorization header, error parse with generic fallback, `credentials: "omit"`, no cookies.
- Unlock flow: for multi-tenant, input token → call `/admin/overview` with Bearer; on success store in sessionStorage and render; on 401 show error; for single-user mode, skip unlock, call public `/status`? `/status` returns JSON `{status, version, multiTenant:true}` in multi-tenant; in single-user returns HTML currently. Use `/xrpc/_health` for version and embed public DID/handle/version in meta tags from server for single-user (safe public values; HTML-escape attributes) or skip handle. Show read-only message.
- Render functions using DOM APIs for all dynamic strings (`createElement`, `textContent`); helper `el(tag, attrs, children)`. No `innerHTML` with untrusted values; static shell HTML may use template string. For modal confirmations, create DOM nodes.
- Forms with client validation mirroring server (password >=12 chars / byte length <=72 via TextEncoder, handle syntax not overly strict, required fields). Show errors from API `{error,message}`.
- Destructive confirms: typed target DID for delete; typed `RESET` for spacesReset; confirm firehose reset checkbox/typed phrase; modal buttons disabled until match.
- One-time secret modal component: displays label/value in readonly input or `<code>` textContent, copy button using navigator.clipboard with fallback select, warning text, close clears value from state/DOM.
- After actions refresh overview/accounts. Handle 401 globally: clear token, show unlock with "Session expired/Unauthorized".
- Spaces panel: if multi-tenant and bindings present (from overview), input/select tenant DID; call getSpacesStatus with `?did=` and Authorization Bearer ADMIN_TOKEN; render safely; reset with confirmation.
- Poll/refresh button only; no auto-poll secrets. Maybe auto-refresh overview every 30s? Optional; avoid interfering with forms. Manual refresh sufficient.
- CSS file with layout, table, forms, buttons, modal, badges, responsive breakpoints, accessible focus visible, system fonts.

**Verify:** manual/browser not available in test environment; write unit tests that fetch routes and inspect HTML/CSP/headers/asset content, and at least static checks that JS contains no `document.cookie`, `localStorage`, `innerHTML` with API values (or avoid innerHTML altogether), and tests for server-side overview. If a headless browser/DOM test setup exists (check devDeps; likely not), add focused DOM tests; otherwise keep JS logic testable by extracting pure functions? Keep scope reasonable: test route handlers + security headers + overview; optionally add lightweight Node/vitest unit test for JS source invariants (no localStorage/cookie, no unsafe inline/eval, contains endpoints). Report browser verification limitation.

### 4. Integrate with single-user mode and existing pages

- Dashboard shell works when `MULTI_TENANT` false: meta mode single-user, renders status page using embedded public info/health; explain tenant management requires multi-tenant mode and link current `/status` page. No `/admin/overview` call in single-user (route not mounted; if user tries, 404). Avoid requiring ADMIN_TOKEN in single-user (no such env var required); do not add new auth checks that could break.
- Optionally add link to `/admin` from `/status` dashboard page and root homepage? Nice but ensure no exposure of secrets; `/admin` is safe (auth enforced server-side). Add to docs instead; optionally small link in `dashboard.ts` single-user page (in scope minimal). Do not disturb existing `/status` tests if any; check tests before changing HTML.
- Update docs: `operate/admin-dashboard.md` describing access, security model (ADMIN_TOKEN in sessionStorage, no cookies, CSP), features, multi-tenant prerequisites (MULTI_TENANT=true, ADMIN_TOKEN, DNS handle verification, invite-only create/migrate), screenshots not required; add sidebar entry in `docs/astro.config.mjs`; link from `operate/monitor.md`, `operate/multi-tenant.md` (coordinate 007), `packages/pds/README.md`, template README. Ensure docs build passes.

**Verify:** tests for `/admin` in both modes (env `MULTI_TENANT` true/false; note `env` read at module scope in index—tests may use separate fixtures/suites or export helper route registration for direct app test; follow existing test patterns that test multi-tenant via worker env fixtures or set env at module load appropriately; if module-scope env check complicates tests, factor dashboard route registration/mode helper to be testable and register in app with runtime c.env where possible (admin app mounting itself is module-scope based on env.MULTI_TENANT; overview is in admin app; shell route runtime can check c.env.MULTI_TENANT)).
- In multi-tenant fixture: GET `/admin` returns HTML with CSP/security headers and mode meta; GET `/admin/assets/app.js|css` 200 correct content-type; GET `/admin/overview` 401 without token, 200 with ADMIN_TOKEN and counts matching accounts; POST `/admin/accounts/delete` etc still require token (existing).
- In single-user fixture: GET `/admin` returns HTML mode single-user; no admin API endpoints available (404 for GET /admin/overview or absent)—test accordingly.

### 5. Security and UX tests

Add `packages/pds/test/admin-dashboard.test.ts` (follow worker/miniflare fixture patterns from existing tests; may need direct Hono app request with env binding; inspect `tenant-isolation.test.ts` for setting env MULTI_TENANT/ADMIN_TOKEN/ACCOUNT_ENCRYPTION_KEY and creating directory/accounts):
1. Shell served with strict CSP (`default-src 'none'`, `script-src 'self'`, `frame-ancestors 'none'`), nosniff, referrer-policy, frame deny; assets correct MIME; no inline script/style/eval in shell or assets; no external URLs/CDN.
2. Overview requires admin Bearer: missing/wrong/same-length-wrong token → 401; valid → 200 with counts reflecting accounts (create accounts/invites in fixture, verify enabled/disabled counts), no sensitive fields (grep response text for known fixture admin token, authToken, signingKey, password hash, jwtSecret, sealed config keys), `Cache-Control: no-store`.
3. Existing admin routes remain protected and unchanged; create/migrate still callable with invite token without ADMIN_TOKEN (regression).
4. One-time secrets not cached: admin invite response has `Cache-Control: no-store` (if header added); UI JS source contains no localStorage/cookie usage and no `innerHTML` (grep asset string).
5. XSS safety: create an account/handle or invite with HTML metacharacters if feasible; server JSON returns raw data (client must escape), and static analysis of app.js confirms dynamic values rendered via textContent/createElement; if feasible test pure escape helper if extracted. At minimum ensure assets don't inject server data.
6. Spaces panel integration: if Spaces bindings fixture available, overview reports bindings/spaces presence and getSpacesStatus with `?did=` + admin token works via dashboard's expected URL (existing spaces adapter tests cover status endpoint auth; add no new route). Ensure dashboard doesn't call spaces endpoints in single-user.
7. Docs presence/link check if docs build test exists; at least file exists and sidebar includes entry.

**Verify:** `cd packages/pds && bunx vitest run test/admin-dashboard.test.ts` and full pds test suite.

### 6. Docs and final verification

Write `docs/src/content/docs/operate/admin-dashboard.md` and add to `docs/astro.config.mjs` sidebar under Operate. Update links mentioned above. Run build/typecheck/test/lint/format/knip and docs build.

## Test plan

Above tests focus on server route auth/headers/overview shape/no secrets, single-user vs multi-tenant mode, asset security invariants, existing admin auth regression, and docs existence. Browser interaction (modal/typing confirmation/copy) is covered by code review and static checks unless a browser test harness exists; report that limitation honestly. Consider extracting JS pure helpers (e.g., validation/password generator) into testable module if app.js stays simple; but inline TS string asset is acceptable with static invariant tests.

## Done criteria

- [ ] `GET /admin` and `/admin/` serve an integrated admin dashboard shell in both modes with strict CSP/security headers and self-hosted JS/CSS assets (no external resources/inline scripts).
- [ ] Multi-tenant unlock uses ADMIN_TOKEN in sessionStorage only; all API calls use Bearer header, no cookies/localStorage; 401 clears token and returns to unlock.
- [ ] Overview page shows version/mode/hostname/account counts/Spaces binding status from a new admin-guarded `GET /admin/overview` with no secrets and no-store cache headers.
- [ ] Accounts management UI supports list/filter, verify handle, reset password (with generate option), reset TOTP, takedown/suspend/restore, delete with typed DID confirmation, and relevant KEM/PLC endpoints if implemented; refresh after actions; errors displayed.
- [ ] Invite/create/did:web/migrate/firehose/Spaces operations UI present with one-time secrets shown once in memory (no persistence), copy button, and destructive confirmations (typed DID/RESET).
- [ ] All dynamic content rendered safely (no innerHTML with untrusted data); forms validate; accessible labels/keyboard/focus; responsive CSS.
- [ ] Single-user mode shows read-only status/instructions without requiring ADMIN_TOKEN; multi-tenant management APIs remain protected (invite-only create/migrate unchanged).
- [ ] Tests added for routes/headers/auth/overview/no-secrets/single-user/multi-tenant/regression; pds tests, build, typecheck, lint, format, knip, docs build pass.
- [ ] Docs page `operate/admin-dashboard.md` added to sidebar and linked from monitor/multi-tenant/PDS README/template README as appropriate.

## STOP conditions

- Admin API contract/auth model differs materially from described (routes missing/renamed, extra auth requirements, listAccounts exposing different data), or `MULTI_TENANT` is read at module scope in a way that prevents testing both modes without harness changes; report scope/harness plan before large rework.
- Serving assets from Worker code conflicts with Hono routing/rate-limit/body middleware or test fixture assumptions; adjust static asset approach (inline with nonce hash) only if CSP remains strict, and report difference.
- Single-user vs multi-tenant mode split cannot be tested in existing test harness without substantial fixture changes; implement testable module and report integration gaps rather than skipping security tests.
- One-time secrets or admin tokens would need to be persisted/logged in browser or server to satisfy UX; STOP and report instead of weakening security.
- Docs build/CI unavailable due environment; complete static verification and report.

## Maintenance notes

- Keep admin API endpoints as source of truth; when adding/changing `/admin/*` routes update dashboard UI, overview, docs, and auth tests. Never add a route under `/admin/` without `isAdmin` unless intentionally invite-only (document it).
- Do not add cookies or CSRF-sensitive state; if moving to cookie auth someday, add CSRF protection/Origin checks and revisit CSP/session design.
- Any future external assets or inline styles/scripts require revisiting CSP; prefer self-hosted assets.
- Dashboard shell/assets are served by the PDS Worker; if template adds static assets binding later, can migrate assets but keep CSP/security headers and tests.
- Keep destructive confirmations and no-store headers; add them to new admin endpoints by default.
