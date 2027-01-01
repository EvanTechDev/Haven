# @getcirrus/space-conformance

Black-box conformance suite and CLI for Atproto Spaces implementations. It exercises space discovery, credentials, sync, membership, writes and policy behavior against any compatible host, and can be embedded in tests via the exported library API.

## Install

```bash
bun add -d @getcirrus/space-conformance
```

## CLI

```bash
bunx space-conformance --help
```

The package exposes its CLI as `space-conformance` and ships its probe lexicons under `lexicons/`. See `--help` for current target/authentication options; the suite is designed to run against local dev servers as well as deployed hosts.

## Library

```ts
import { /* suite exports */ } from "@getcirrus/space-conformance";
import { /* full suite */ } from "@getcirrus/space-conformance/full";
```

## Scripts

```bash
bun run build
bun run test
bun run check
bun run vendor-lexicons
```

## Related

- [`@getcirrus/spaces`](../spaces/)
- [`@getcirrus/pds`](../pds/)
- Cirrus docs: `docs/src/content/docs/concepts/spaces.md`
