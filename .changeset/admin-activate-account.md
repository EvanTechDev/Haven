---
"@getcirrus/pds": patch
---

Multi-tenant operators can now activate a migrated account directly with `POST /admin/accounts/activate` and the admin token, sending `{did}`. This clears the migration-pending flag and activates the repository (emitting the account, identity and sync events) for accounts whose migration client never completed the final `activateAccount` step.
