---
"@getcirrus/pds": patch
---

`signPlcOperation` no longer fails with "Could not fetch current PLC state" just because plc.directory is unreachable from the Worker mid-migration. Fetching the current operation now retries transient directory failures (525/429/block pages) with a descriptive User-Agent and falls back to `/log/last`; in multi-tenant mode the last operation the PDS has seen land is also cached in the tenant config, so signing still has the prev CID and rotation keys when the directory cannot be reached at all. Operators can seed that cache for an account whose state was never observed by POSTing the current signed operation (from the audit log) to `/admin/accounts/plc-state` with `{ did, operation }`. No configuration changes are required.
