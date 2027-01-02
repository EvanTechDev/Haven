# Multi-tenant PDS

**Status:** In progress

## Goal

Evolve Cirrus into an invite-managed, serverless multi-tenant PDS while
retaining its Cloudflare Workers, Durable Objects, and R2 architecture. Do not add Neon.

Existing deployments must keep their current single-account behavior and data.
Tenant repositories must be isolated by DID, with account-specific
authentication, OAuth state, signing material, and blob ownership.

## Account lifecycle

- Administrators issue invitations; public self-registration is disabled.
- An invited user can create a new `did:plc` account or migrate an existing
  `did:plc` account.
- New accounts provide a handle on a domain they control and prove it resolves
  to the new DID before activation.
- Generate and display a recovery key during new identity creation. Do not
  retain its private half.
- Encrypt each tenant's PDS signing key and other account secrets at rest with
  a Cloudflare Worker secret. Never store plaintext private keys in SQLite.

## Architecture direction

- A control-plane Durable Object stores invitation and account-directory data.
- Each DID maps to its own `AccountDurableObject`, SQLite repository, OAuth
  store, and firehose sequence.
- Keep blob objects in R2 and scope ownership/authorization by DID.
- Resolve a tenant from a verified account identifier for login, a DID/handle
  for public identity and sync calls, and a verified token subject for
  authenticated calls. Never trust an unverified request DID as authorization.
- Keep the current single-account deployment path and its Durable Object ID
  stable for backward compatibility.

## Milestones

1. **PLC identity bootstrap.** Build and test creation of a signed genesis
   operation and deterministic `did:plc` identifier. Submission and recovery
   key handling are part of the account-creation flow.
2. **Account directory and invitations.** Add a Durable Object-backed
   directory, protected admin provisioning, invitation lifecycle, and
   encrypted account configuration.
3. **Tenant routing and isolation.** Route each request to the account
   configuration and per-DID Durable Object; cover authentication, blobs,
   sync, OAuth, firehose, and proxy signing.
4. **Onboarding and migration.** Add invited `createAccount` support for
   `did:plc`, handle verification, and tenant-aware inbound migration.
5. **CLI, docs, and compatibility.** Add admin invite/account commands, update
   deployment templates and docs, and validate existing single-account
   deployments remain unchanged.

## Current implementation

- Signed PLC genesis creation and submission, with an offline recovery key.
- Durable Object account directory with hashed, expiring, single-use invites.
- AES-GCM encryption for tenant credentials in both directory and account
  Durable Objects.
- New-account onboarding with DNS TXT handle verification before activation.
- Existing `did:plc` migration preparation, source-PDS identity update, CAR
  migration and account activation through the existing CLI.
- Standard inbound migration via `createAccount` with an existing `did`
  plus a service-auth JWT from the current PDS (audience
  `did:web:<PDS hostname>`, lxm-bound): binds the existing DID
  migration-pending/deactivated for importRepo + PLC move +
  activateAccount, instead of minting a new DID. `plcOp` in
  createAccount is rejected explicitly.
- Tenant lookup for session JWTs, static account tokens, OAuth access/refresh
  tokens, repo identifiers, login identifiers and passkey registration tokens.
- Per-DID account routing, repo list aggregation and R2 blob namespace
  separation; legacy single-account DO naming remains unchanged.

Multi-account firehose aggregation is implemented (directory DO assigns the
global seq, dedupe on did+localSeq, account watermark + alarm retry, prune
keeps the latest 10000 aggregated and local events). Standard invited
`createAccount`, `moderation.createReport` proxying, did:web tenants,
per-tenant Spaces (own KEM key in the encrypted config, per-tenant space
index, Space DO resolves the authority tenant's signing key), a directory
token index for OAuth/passkey/static-token lookup (OAuth access/refresh
pairs are indexed at issuance time via a storage wrapper in
`tenant-token-index.ts`, revocation removes the pair, and the scan
fallback still backfills pre-index tokens or a failed index write), and
full account deletion (account DO wipe + R2 prefix +
directory record, idempotent) are implemented. The default remains
single-user.

KEM publication: new did:plc tenants carry `#atproto_kem` in the genesis
operation; `GET /admin/accounts/kem` exports the public key and
`POST /admin/accounts/publish-kem` signs the PLC update with the PDS
signing key (a rotation key), returning the signed operation for external
submission when plc.directory is unreachable from the Worker; idempotent.
Multi-tenant Spaces routing resolves the operator by method role
(authority-hosted methods from the space URI, revocation from the service
JWT audience, credential reads from the audience header), same-host
notify deliveries dispatch internally instead of fetching the Worker's own
hostname, and writer DO alarm retries sign as the repo author.

## TOTP + scoped app passwords (2027-01-01)

TOTP two-factor: setupTotp/enableTotp/disableTotp/getTotpStatus
(full password session only), sealed secret (tenant key, AAD did:totp),
10 one-time backup codes (hash-only), ±1 step window, step replay
guard, 5-failure/5-minute lockout. Password logins require the factor
via `authFactorToken` (official field; `totpCode` alias) in
createSession and the OAuth consent form; app passwords and passkeys
are exempt, matching reference-PDS semantics. Operator reset:
POST /admin/accounts/reset-totp.

Scoped app passwords: createAppPassword accepts optional OAuth-syntax
`scope`; the session access token carries it and the existing scope
checks apply (repo/blob/rpc/account/identity). Refresh re-reads the
stored scope. Unscoped app passwords remain legacy full-trust.
