# @getcirrus/check

Web-based PDS verifier for AT Protocol, deployed at [check.cirrus.earth](https://check.cirrus.earth).

It is a Solid + Vite single-page app that runs anonymous, read-only and opt-in write checks for:

- identity and DID/handle resolution
- server discovery and OAuth metadata
- repository reads and writes
- blob upload/download
- firehose event delivery
- account status

It also includes a Spaces conformance view backed by `@getcirrus/space-conformance`. Recent runs are kept only in browser `localStorage`; nothing is uploaded to a server. Write checks must be explicitly selected by the user and may create test data on the target PDS.

## Development

```bash
bun install
bun run --filter @getcirrus/check dev
bun run --filter @getcirrus/check build
bun run --filter @getcirrus/check typecheck
```

Deploy with `bun run --filter @getcirrus/check deploy` (requires Wrangler authentication). See `wrangler.jsonc` for the custom-domain route.

## Scope and safety

- Only run write probes against a PDS you control.
- No credentials are stored by the verifier; results remain in the browser.
- If you need CI verification, extract the read-only checks into a CLI rather than automating write probes without explicit configuration.
