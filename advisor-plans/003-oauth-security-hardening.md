# 003 — OAuth security hardening: passkey flow, code consumption, client JWKS fetch

**Executor instructions:** This plan is self-contained. Verify the live OAuth provider code matches Current state; if line ranges/structure differ, STOP and report. Implement fixes with regression tests. Only edit files in Scope.

**Drift check:** This workspace has no `.git` metadata; compare live `packages/oauth-provider/src/provider.ts`, `packages/oauth-provider/src/client-auth.ts`, related tests, and PDS OAuth rendering code to the excerpts below. Do not rely on line numbers alone.

## Status

- Priority: P1
- Effort: M
- Risk: MED (OAuth flow security-sensitive)
- Depends on: 001 (recommended)
- Category: Security / correctness
- Planned at: 2027-01-01 (no git metadata available)

## Why this matters

Three related OAuth issues:

1. **Passkey authorization bypasses high-risk scope acknowledgment and burns PAR early.** `handlePasskeyAuth` checks acknowledgment using caller-supplied `oauthParams.scope` *before* replacing it with the stored PAR record. A caller can send a benign scope plus acknowledgment, pass the check, and then have the PAR's actual high-risk scope substituted without acknowledgment. It also consumes the one-time PAR (`retrieveParams` default `consume: true`) before verifying the passkey or validating required params/client/redirect/scope/PKCE, so a failed/abandoned passkey attempt permanently burns the request_uri. It also omits the PKCE `code_challenge_method`/challenge validation done by the authorize POST path.
2. **Authorization-code token exchange consumes the code before validating client/redirect/PKCE/DPoP.** Any invalid token request (typo, wrong verifier, missing DPoP) burns a valid authorization code, forcing the user to re-authorize. This is a correctness/self-DoS issue; verify intended behavior and fix so validation happens before consumption (or document/tests if code invalidation on bad attempt is intentional).
3. **Hardening in client auth and consent HTML:** `verifyClientAssertion` fetches client-controlled `jwks_uri` with no timeout, no redirect control, and unbounded `res.json()` (DoS/SSRF hardening). `renderConsentError` echoes `auth_factor_token` back into a hidden field on failed login (TOTP code retained in page HTML). Authorize POST path is otherwise safe; do not regress its PAR-as-source-of-truth behavior.

## Current state

### Provider passkey flow

`packages/oauth-provider/src/provider.ts` `handlePasskeyAuth` (~lines 1212-1400) currently does, in order:

1. Parse JSON body (`oauthParams`, `response`, `acknowledgedRisks`).
2. Call `hasAcknowledgedHighRiskGrants(oauthParams.scope ?? ATPROTO_SCOPE, acknowledgedRisks)` (~1241-1257).
3. If `this.enablePAR`: require `request_uri` + `client_id`, then call `this.parHandler.retrieveParams(requestUri, oauthParams.client_id)` (default consumes), then set `oauthParams = { ...parParams, request_uri }`.
4. Call `verifyPasskey(response, challenge)` (~1282).
5. Validate required params (response_type=code, client_id, redirect_uri, etc.), resolve client, check redirect URI, `isScopeWithinDeclared`, parse/expand scope, `finalizeScopeForGrant`, save auth code with `codeChallengeMethod` hardcoded `"S256"`.

Compare `handleAuthorizePost` (~548-720), which retrieves PAR with `{ consume: false }` as source of truth, whitelists form fields (`action`, `password`, `response_mode`, `auth_factor_token`), merges `{...parParams, ...formOnly, request_uri}`, validates required params/PKCE `code_challenge_method` S256/challenge format/client/redirect/scope, checks high-risk ack against `params.scope` after merge, and consumes PAR atomically only after auth/allow. Reuse that validation ordering logic; do not duplicate inconsistently if a shared validation helper can be extracted without a large refactor.

`packages/oauth-provider/src/par.ts` `retrieveParams` around line 283 supports a consume flag (find the exact signature/helper used by authorize POST). If no separate consume method exists, inspect `/authorize` handling to see how it peeks then consumes.

### Consent error rendering

`packages/pds/src/oauth.ts` or `packages/oauth-provider/src/ui.ts` (locate `renderConsentError`) strips `password` and `action` from hidden `oauthParams`, but does not strip `auth_factor_token`. It uses escaping (`escapeHtml`) for hidden field names/values and error text—preserve that.

### Client auth JWKS fetch

`packages/oauth-provider/src/client-auth.ts:99-105` fetches `client.jwksUri` via injected `fetchFn` with only `Accept: application/json`, then `res.json()`. No timeout/redirect/size handling. Client metadata validation elsewhere restricts client URL scheme (verify in `client-resolver.ts`); still bound the fetch server-side.

### Authorization code exchange

`packages/oauth-provider/src/provider.ts:770-1050` `authorization_code` grant validates that code/client_id/redirect_uri/code_verifier are present, authenticates client, then calls `consumeAuthCode`/equivalent **before** checking `client_id`/`redirect_uri`/PKCE/DPoP. Inspect the exact storage interface (`auth-store`/`oauth-provider` storage types) for peek vs consume methods. Tests: `packages/oauth-provider/test/{oauth-flow,pkce,high-risk-grants,client-auth,client-resolver,dpop,par,scopes,audit-regressions}.test.ts`. `high-risk-grants.test.ts` has passkey ack tests (~230-250) but no bypass/PAR-burn cases.

## Commands

| Purpose | Command |
|---|---|
| Install | `bun install` |
| Build oauth-provider + pds (workspace deps) | `bun run build` |
| OAuth provider tests | `bun run --filter @getcirrus/oauth-provider test` |
| PDS tests (for OAuth UI/rendering) | `bun run --filter @getcirrus/pds test:unit` |
| Full test | `bun run test` |

## Scope

In scope:
- `packages/oauth-provider/src/provider.ts`
- `packages/oauth-provider/src/client-auth.ts`
- `packages/pds/src/oauth.ts` / `packages/oauth-provider/src/ui.ts` wherever `renderConsentError` lives (strip `auth_factor_token`)
- OAuth-provider tests under `packages/oauth-provider/test/` and PDS OAuth rendering tests if applicable

Out of scope:
- Changing token formats or scopes model
- Broad consent UI redesign
- Adding new OAuth grants/clients features
- Spaces attestation fetch (already has timeout/redirect controls)

## Git workflow

If git exists, branch `advisor/003-oauth-security-hardening`; do not push/PR. No `.git` here.

## Steps

### 1. Fix passkey authorization ordering and validation

In `handlePasskeyAuth`:

1. Parse request body and require/validate response object as today.
2. Do **not** perform the high-risk acknowledgment check before PAR resolution.
3. If `enablePAR`:
   - Require `request_uri` and `client_id` (same errors as today).
   - Retrieve PAR params **without consuming** (use the same peek mode as `handleAuthorizePost`; if `retrieveParams` has no peek mode, add a safe `{ consume: false }` option or peek helper following existing PAR storage API).
   - Merge `oauthParams = { ...parParams, request_uri }`; ignore caller-supplied scope/client/redirect/etc. from the JSON body except fields explicitly allowed for passkey flow (inspect existing whitelist behavior; at minimum do not let body scope override PAR scope).
4. Validate authorization params **before** consuming PAR and before/around passkey verification so invalid requests fail cleanly:
   - required params (`response_type === "code"`, `client_id`, `redirect_uri`, `code_challenge` etc. as authorize requires),
   - `code_challenge_method` must be `"S256"` when present (and challenge format valid; reuse the shared validation used by authorize POST),
   - resolve client via client resolver and verify redirect URI allowed,
   - parse scope with provider options (`allowIncludes`, `allowSpaceScopes`) and check `isScopeWithinDeclared(client, scope)`,
   - check `hasAcknowledgedHighRiskGrants(oauthParams.scope ?? ATPROTO_SCOPE, acknowledgedRisks)` against the **final merged/stored** scope.
5. Verify the passkey (`verifyPasskey(response, challenge)`) and handle failure without consuming PAR (the user should be able to retry with a fresh passkey assertion for the same `request_uri` until expiry; this is the desired fix for premature burn). Ensure challenge consumption/replay behavior for passkey itself remains single-use per its own challenge handling—do not weaken WebAuthn replay protection.
6. After passkey + parity validations succeed, atomically consume PAR (default `retrieveParams` or a dedicated atomic consume that also checks `client_id`/request_uri and fails if already consumed), then finalize scope and save the auth code. If the atomic consume fails (race/replay), return the existing invalid request/request_uri error and do not issue a code. Do not issue a code before consume succeeds.
7. Ensure no error path consumes PAR before verification. If a validation helper needs to know the stored PAR for scope expansion, keep peek data immutable.

Preserve existing response shape/errors as much as tests expect; add specific errors matching authorize POST where currently missing (e.g. invalid `code_challenge_method`).

**Verify:** add regression tests (Step 4) and run oauth-provider tests.

### 2. Fix authorization_code consumption order (if validation-before-consume is adopted)

Inspect storage interface (`authStore` methods) used by `provider.ts` for auth codes. There is likely `getAuthCode`/peek and `consumeAuthCode` (or similar). Refactor token exchange so:
- Read/peek the code record.
- Authenticate client, verify code belongs to `client_id`, `redirect_uri`, PKCE (`verifyPkceChallenge`), DPoP proof/jkt binding, and expiry/used state.
- Only after all validations pass, atomically consume the code (conditional consume; if another request already consumed, return `invalid_grant`). Then issue/save access+refresh tokens and return.
- If the storage layer only exposes atomic consume returning data, add a non-consuming read or a consume-after-validation method consistent with the storage interface. Do not introduce a race where two exchanges both pass validation and both consume: the final consume must be atomic/conditional.
- Decide and document behavior for a code presented with an invalid verifier: validation fails before consume; the legitimate client can retry. This fixes the self-DoS. Keep replay protection: once successfully consumed, subsequent requests fail `invalid_grant`.

**Verify:** add test that an exchange with wrong `code_verifier`/redirect/DPoP returns `invalid_grant`/error but the valid retry with correct parameters still succeeds; and a consumed code cannot be reused.

### 3. Harden client JWKS fetch and consent error echo

**Client JWKS (`packages/oauth-provider/src/client-auth.ts`):**
- Validate `jwksUri` is a parseable `https:` URL with no embedded credentials before fetching (reuse client URL validation helpers if present). If invalid, fail client authentication deterministically.
- Use an `AbortController`/timeout (e.g. 5 seconds, matching Spaces attestation style) around `fetchFn` with `redirect: "manual"` (or reject any 3xx). Note injected `fetchFn` signature in tests may not accept full RequestInit; inspect and extend type/test fakes.
- Reject non-2xx and 3xx responses; enforce a body size ceiling (e.g. read text/arrayBuffer and abort or check `Content-Length`, cap ~64 KiB; do not call unbounded `res.json()`). Parse JSON only after size check; return a clear client-auth error on timeout/oversize.
- Do not leak fetched content in errors.

**Consent error echo (`renderConsentError`):**
- Remove `auth_factor_token` from echoed hidden `oauthParams` in addition to `password` and `action`, so a failed TOTP login doesn't persist the code in HTML. Ensure subsequent retry flow still works (hidden field omitted means user re-enters code; acceptable for error page).
- Verify `escapeHtml` still applied to all echoed values and error messages.

**Verify:** tests for client-auth fetch timeout/redirect/oversize and for consent error HTML not containing submitted auth factor token.

### 4. Regression tests

Add to `packages/oauth-provider/test/high-risk-grants.test.ts` (or nearest):
1. **Ack bypass regression:** create a PAR record whose stored scope triggers high-risk acknowledgment (use existing high-risk scope fixtures/tests), call passkey-auth with JSON body containing a benign `oauthParams.scope` and an acknowledgment only for the benign scope (or acknowledgedRisks forged). Expected: request rejected with high-risk acknowledgment error, no authorization code issued. Note if passkey verification is mocked/passes before ack, ensure ack check occurs regardless and error is returned.
2. **PAR not burned on failed passkey:** create PAR, call passkey-auth with a failing/invalid passkey `response`; expect error; then call again with a valid mocked passkey response and same `request_uri`; expect success (code issued). Ensure test exercises the real order, not a mock that bypasses verify.
3. **PKCE method validation:** PAR/request with `code_challenge_method` other than `S256` (e.g. `plain`) rejected in passkey path, matching authorize path.
4. Existing authorize POST high-risk tests continue passing (ack after PAR merge; PAR consumed only on allow).

Add to token exchange tests:
5. Invalid verifier/redirect/DPoP attempt does not consume code; valid retry succeeds; second successful exchange fails invalid_grant/replay.

Add to `client-auth.test.ts`:
6. JWKS fetch that rejects/aborts (timeout), redirects (3xx), or returns oversized body fails client auth without hanging; normal valid JWKS still succeeds.

Add to PDS or oauth-provider UI tests:
7. `renderConsentError` HTML does not include submitted `auth_factor_token` in hidden inputs; still escapes malicious values.

**Verify:** `bun run --filter @getcirrus/oauth-provider test` and PDS relevant tests pass.

## Test plan

Use existing test scaffolding in `packages/oauth-provider/test/high-risk-grants.test.ts`, `oauth-flow.test.ts`, `pkce.test.ts`, `client-auth.test.ts`, `par.test.ts`. Prefer real provider methods with in-memory storage and injected fake passkey/fetch rather than hand-rolled mocks that bypass ordering. Assert both HTTP/error results and side effects (no code stored, PAR still retrievable on failed passkey, code consumed after success).

## Done criteria

- [ ] Passkey path checks high-risk ack against final (PAR-derived) scope; benign body scope cannot bypass stored PAR scope.
- [ ] Passkey path validates required params, S256 PKCE method/challenge, client/redirect/scope before consuming PAR; failed passkey/invalid request leaves PAR usable until expiry; success consumes atomically once and issues exactly one code.
- [ ] Authorization-code exchange validates client/redirect/PKCE/DPoP before atomic consumption; invalid attempts don't burn valid code; replay still rejected.
- [ ] JWKS fetch has https validation, timeout, redirect rejection, and bounded response size; tests cover timeout/redirect/oversize.
- [ ] `renderConsentError` omits `auth_factor_token` from echoed hidden fields.
- [ ] OAuth-provider tests, PDS OAuth tests, build and typecheck pass.

## STOP conditions

- PAR storage API cannot support peek-without-consume or atomic consume-after-validate; report the interface gap before altering storage formats.
- Passkey verification itself consumes a challenge tied to request_uri such that retry semantics are impossible; report and propose alternative (issue new passkey challenge endpoint) rather than silently keeping PAR burn.
- Existing tests encode the buggy behavior (e.g. expect PAR consumed on failed passkey or caller scope to control ack); update tests intentionally and document in the commit message, but STOP if product intent is unclear.
- JWKS fetch fake signature makes timeout/redirect testing impossible without broad test rewrites; implement production hardening and add focused unit tests around the fetch wrapper.

## Maintenance notes

- Keep the authorize POST and passkey paths using the same validation helpers/order; future changes to PAR/scope/PKCE must update both. Consider extracting a shared `validateAuthorizationRequest(params, client, providerOptions)` helper in a follow-up, but not required if the diff would be large.
- High-risk scope recognition is security-critical; new high-risk grant types must be added to the acknowledgment helper and tests here.
- OAuth storage is Durable Object SQLite in PDS and in-memory/file test storage in oauth-provider; any new peek/consume semantics must remain consistent across implementations.
