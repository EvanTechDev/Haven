---
"@getcirrus/pds": patch
---

Account creation now retains the signed PLC genesis operation in the sealed tenant config until plc.directory accepts it. If submission fails at creation time, the disabled account is no longer stranded: administrators can export the operation with `GET /admin/accounts/plc-genesis?did=<did>`, retry submission with `POST /admin/accounts/retry-plc-genesis`, and `POST /admin/accounts/verify-handle` retries submission automatically before verifying. The recovery key is still never stored. Published-state checks (creation confirmation, retry, and the verify-handle endpoint check) fall back to the Slingshot mini-doc when plc.directory is unreachable from the Worker, so an externally submitted genesis operation is recognised instead of being reported as a submission failure. No configuration changes are required.
