# @getcirrus/spaces

Atproto Spaces engine (beta) for Cloudflare Workers: permissioned space repos, space hosting, credentials, policies and Durable Object storage.

> **Beta:** Spaces are under active development and alpha-compatible changes may occur. Space records, writer state and blobs are encrypted at rest with AES-256-GCM under a per-space key derived from the host's `#atproto_kem` secret (`SPACES_KEM_KEY`); the host can still decrypt while serving authorized requests, and exported STAR archives are plaintext. Multi-account-per-space is not supported yet.

## Install

```bash
bun add @getcirrus/spaces
```

## What this package provides

- Space and SpaceIndex Durable Object classes, storage schema and RPC helpers.
- Space route handlers implementing `com.atproto.space.*` and `com.atproto.memberspace.*`.
- Credential/delegation token verification, client attestation, HTTP message signatures and space policy evaluation.
- Hooks used by `@getcirrus/pds` to host tenant/account spaces behind `SPACES_ENABLED="true"`.

Most users should run Spaces through `@getcirrus/pds` and the `pds spaces ...` CLI rather than wiring the engine directly. See the Cirrus documentation for deployment setup and the standalone space host plan for future standalone hosting.

## Scripts

```bash
bun run build
bun run test
bun run check
```

## Related

- [`@getcirrus/pds`](../pds/)
- [`@getcirrus/space-conformance`](../space-conformance/)
- Cirrus docs: `docs/src/content/docs/concepts/spaces.md` and `docs/src/content/docs/guides/enable-spaces.md`
