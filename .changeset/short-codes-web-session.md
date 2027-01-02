---
"@getcirrus/pds": patch
"@getcirrus/oauth-provider": patch
---

All hand-typed codes now use the official atproto shape `XXXXX-XXXXX` (uppercase, case-insensitive on entry, hyphen optional): invite codes (including permanent and `com.atproto.server.createInviteCode(s)`), email confirmation, password reset, account deletion, PLC operation signature, and TOTP backup codes. Codes issued before this change keep working until they expire or are used. PLC signature codes are now stored hashed on the account instead of being stateless tokens, so they are single-use; the admin `GET /admin/accounts/plc-token` endpoint returns the short code. Code verification endpoints are rate limited per IP.

Browser sign-in is remembered for 7 days: after signing in on the OAuth authorize page or the account portal, later authorizations show the remembered account(s) and need no password (pick another remembered account, or use a different account with its password; `prompt=login` still forces a fresh password), and `/account` opens signed in. Sessions are opaque cookie tokens stored hashed server-side, revocable on logout, and expire after 7 days.
