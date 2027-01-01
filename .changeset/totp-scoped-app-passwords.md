---
"@getcirrus/pds": minor
"@getcirrus/oauth-provider": minor
---

TOTP two-factor authentication and granular app-password scopes.

- TOTP enrollment (`setupTotp`/`enableTotp`/`disableTotp`/`getTotpStatus`), sealed secret storage, one-time backup codes, replay guard and failure lockout. Password logins (`createSession` via `authFactorToken`, OAuth consent form) require the factor when enabled; app passwords and passkeys are exempt. Operator reset via `POST /admin/accounts/reset-totp`.
- `createAppPassword` accepts an optional OAuth-syntax `scope`; scoped app-password sessions carry it in the access token and are checked by the same scope machinery as OAuth tokens. Unscoped app passwords remain legacy full-trust.
