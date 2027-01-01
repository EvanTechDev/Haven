---
"@getcirrus/pds": patch
"@getcirrus/spaces": patch
---

Multi-tenant PDS: new did:plc accounts publish `#atproto_kem` in their
genesis operation, and administrators can backfill existing accounts with
the new `/admin/accounts/kem` and `/admin/accounts/publish-kem` endpoints
(idempotent; the signed operation is returned when plc.directory cannot be
reached from the Worker). Multi-tenant Spaces now routes authority-hosted
methods (authorizeSpaceSync, listWriters, notifyRepoUpdate) to the space
authority tenant, delivers same-host notifications internally, and signs
writer notification retries as the repo author. No configuration changes
required; existing deployments pick this up on redeploy.
