---
"@getcirrus/pds": patch
---

Migration no longer fails at the last step when plc.directory is unreachable from the Worker (525s from its Cloudflare front): `submitPlcOperation` now retains the signed operation as pending and reports success so the client can activate the account, instead of returning a 502. Only a genuine directory rejection (bad signature, stale prev) still errors.

Operators must run an external submitter for retained operations to land: poll `GET /admin/plc-pending` (admin token) from a network plc.directory accepts, POST each operation to `https://plc.directory/{did}` (with `If-Match: *` for updates), then `POST /admin/accounts/plc-pending/confirm` with `{did}`. Until an operation lands, the DID document still points at the old PDS.
