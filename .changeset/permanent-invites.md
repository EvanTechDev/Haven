---
"@getcirrus/pds": patch
---

Multi-tenant operators can now create a permanent invite: `POST /admin/invites` with `{permanent: true}` (or `pds admin invite --permanent`) returns a multi-use invite token that never expires and is not burned by account creation. Ordinary invites stay single-use with 1–30 day expiry. Treat a permanent invite like a shared secret: anyone holding it can create accounts until it is removed from the tenant directory.
