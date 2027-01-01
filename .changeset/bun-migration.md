---
"@getcirrus/pds": patch
"create-pds": patch
"upgrade-pds": patch
---

The repository now uses bun (1.5) instead of pnpm: `bun install`, `bun run build/test/check`, `bun fmt`, `bun lint`, and `bun check` for types. Projects created or upgraded by the CLIs can still use npm, yarn, pnpm, or bun; no action is required for existing deployments.
