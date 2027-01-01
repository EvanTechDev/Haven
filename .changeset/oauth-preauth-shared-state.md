---
"@getcirrus/pds": patch
---

Multi-tenant OAuth login now works before a tenant is known: client
metadata, PAR requests, and DPoP nonces live in shared directory state
instead of an account Durable Object, so pushed authorization requests
no longer fail with "Account Durable Object must be configured before
use". No configuration change is required; existing per-account client
caches are simply re-fetched.
