# Plan 016: Require client authentication on refresh grants and validate localhost redirect URIs

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving on. If
> anything in "STOP conditions" occurs, stop and report — do not improvise.
> When done, update the status row for this plan in `advisor-plans/README.md`
> — unless a reviewer dispatched you and told you they maintain the index.
>
> **Drift check (run first)**: `git diff --stat 3c19eac..HEAD -- packages/oauth-provider/src/provider.ts packages/oauth-provider/src/client-resolver.ts`
> If either file changed, compare the excerpts below against live code; on a
> mismatch, treat it as a STOP condition.

## Status

- **Priority**: P1
- **Effort**: S
- **Risk**: LOW
- **Depends on**: none
- **Category**: security
- **Planned at**: commit `3c19eac`, 2027-01-02

## Why this matters

Two OAuth authorization flaws let an attacker bypass client authentication or
deliver authorization codes to arbitrary remote origins:

1. `handleRefreshTokenGrant` skips `authenticateClient` whenever `client_id`
   is omitted, and skips the `client_id` binding check. A stolen refresh token
   from a `private_key_jwt` client can be redeemed without a client assertion.
2. A "localhost" client's `redirect_uri` query parameter is trusted verbatim;
   `client_id=http://localhost?redirect_uri=https://evil.example/cb` registers
   an arbitrary HTTPS redirect target, so a consenting user's authorization
   code is sent to the attacker.

Both violate RFC 6749 / the atproto OAuth client contract and are exploitable
without any special conditions. Fixing them makes the token endpoint and
localhost-client parsing match the spec.

## Current state

- `packages/oauth-provider/src/provider.ts` — token endpoint, refresh grant.
  Lines 1026–1053:

  ```ts
  // Authenticate client if client_id is provided
  if (params.client_id) {
    try {
      await authenticateClient(params, async (clientId) => { ... }, { ... });
    } catch (e) { ... }
  }
  ```

  Lines 1055–1060:

  ```ts
  // Peek for client/DPoP checks; the rotation itself is atomic.
  const existingData = await this.storage.getTokenByRefresh(refreshToken);
  if (existingData) {
    if (params.client_id && params.client_id !== existingData.clientId) {
      return oauthError("invalid_grant", "client_id mismatch");
    }
  ```

- `packages/oauth-provider/src/client-resolver.ts` — localhost client parsing.
  Lines 59–96 accept any `http://localhost` URL as a localhost client and put
  the `redirect_uri` query parameter directly into `redirectUris` without
  validating scheme/host. Lines 347–364 compare the requested redirect URL
  against that same attacker-controlled list (scheme, hostname, path only).

- Existing OAuth provider tests live in `packages/oauth-provider/test/`
  (e.g. `oauth-flow.test.ts`, `client-resolver.test.ts`, `pkce.test.ts`).
  Match their `describe`/`it` style and use the provider factory helpers
  already imported there.

## Commands you will need

| Purpose | Command | Expected |
|---|---|---|
| Build workspace | `bun run build` | exit 0 |
| OAuth provider typecheck | `bun run --filter @gethaven/oauth-provider typecheck` | exit 0 |
| OAuth provider tests | `bun run --filter @gethaven/oauth-provider test` | all pass |
| Lint | `bun run lint` | exit 0 |

## Scope

**In scope**:
- `packages/oauth-provider/src/provider.ts`
- `packages/oauth-provider/src/client-resolver.ts`
- Tests under `packages/oauth-provider/test/` (add regression tests; update
  existing tests that intentionally omit `client_id` on refresh)

**Out of scope**:
- Changing authorization_code grant semantics, PAR/passkey flow, consent UI.
- Client metadata/JWKS caching and fetch hardening (covered by plan 017).
- PDS-side OAuth routes and storage schema.

## Git workflow

- Branch: `advisor/016-oauth-token-client-auth-and-redirect`
- Commit per step; match existing messages (short imperative subject, e.g.
  `Require client_id on refresh_token grants`).
- Do NOT push or open a PR unless instructed.

## Steps

### Step 1: Require `client_id` and always authenticate on refresh grants

In `handleRefreshTokenGrant`, reject with `oauthError("invalid_request", ...)`
when `params.client_id` is absent. Then always call `authenticateClient` for the
grant (for public `tokenEndpointAuthMethod: "none"` clients this passes without
an assertion; confirm by reading `client-auth.ts` `authenticateClient`). Keep
the existing `existingData` peek; change the mismatch check to unconditional
`params.client_id !== existingData.clientId` → `invalid_grant`. Ensure the
token lookup/rotation still happens after auth and DPoP checks.

**Verify**: `bun run --filter @gethaven/oauth-provider test` → existing refresh
tests pass (update any test that omits `client_id` to send it).

### Step 2: Validate localhost redirect URIs in `parseLocalhostClientMetadata`

After reading `redirectUriParam`, parse it as a URL and reject (throw/return
null handled by caller as `invalid_client`) unless:
- protocol is `http:`
- hostname is a loopback host (`127.0.0.1`, `[::1]`, or `localhost` if the
  existing tests require it)
- no username/password.
Use the same rule in `matchesLocalhostRedirectUri`: require the requested
redirect URI to satisfy the same loopback rule before matching hostname/path.
Also reject a client_id URL containing a path other than `/` if present.
Tests that rely on arbitrary hosts in redirect_uri must be updated to loopback.

**Verify**: `bun run --filter @gethaven/oauth-provider test` → all pass.

### Step 3: Add regression tests

Add tests covering: refresh with missing `client_id` rejected; refresh with
mismatched `client_id` rejected; confidential client refresh without assertion
rejected; localhost client with `redirect_uri=https://evil.example/cb` rejected
by `resolveClient`/`validateRedirectUri`; loopback redirects with ports still
accepted.

**Verify**: `bun run --filter @gethaven/oauth-provider test` → pass, including
the new cases.

## Test plan

- New tests in `packages/oauth-provider/test/oauth-flow.test.ts` (or the
  existing refresh-token test file) and `client-resolver.test.ts`; model after
  existing provider/client resolution tests.
- Cover: missing client_id, wrong client_id, public client without assertion
  succeeds, private_key_jwt without assertion fails, malicious localhost
  redirect rejected, valid loopback redirects accepted.

## Done criteria

- [ ] `bun run --filter @gethaven/oauth-provider typecheck` exits 0
- [ ] `bun run --filter @gethaven/oauth-provider test` exits 0
- [ ] `grep -n "if (params.client_id)" packages/oauth-provider/src/provider.ts` shows no auth-gating on client_id omission (the only remaining uses must be validation, not skipping auth)
- [ ] New regression tests exist for both findings
- [ ] No files outside scope modified (`git status --short`)

## STOP conditions

- `authenticateClient` rejects public clients without `client_id`/assertion in a
  way that cannot be fixed inside the in-scope files without changing the
  storage/client model — stop and report.
- Existing tests require `localhost` redirect URIs to non-loopback hosts because
  of a documented product decision (check comments) — stop and report.
- The live code at the cited lines does not match the excerpts.

## Maintenance notes

- Future token endpoint grants must also require `client_id` and call
  `authenticateClient`; a shared helper is desirable if another grant is added.
- Localhost clients intentionally allow port differences on loopback; do not
  tighten that without checking RFC 8252 and existing CLI flows.
