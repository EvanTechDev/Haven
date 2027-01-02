---
"@getcirrus/pds": patch
---

PLC operation signature tokens are now actually delivered. `requestPlcOperationSignature` emails the token to the account's email address when a mail provider is configured (set the `RESEND_API_KEY` secret and a verified `EMAIL_FROM` to enable this). Without a mail provider, multi-tenant operators can fetch a current token for any account from `GET /admin/accounts/plc-token?did=<did>` with the admin token and hand it to the account owner, instead of migration clients waiting for an email that never arrives.
