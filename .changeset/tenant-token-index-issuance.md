---
"@getcirrus/pds": patch
---

In multi-tenant deployments, OAuth access and refresh tokens are now recorded in the tenant directory's token index when they are issued, so the first request using a new token resolves its tenant directly instead of scanning every account. Revoked token pairs are removed from the index. No action is needed: there is no configuration, wrangler, or secret change, tokens issued before this change are still found by the existing scan-and-backfill fallback, and single-account deployments are unchanged.
