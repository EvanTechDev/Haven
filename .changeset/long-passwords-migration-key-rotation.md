---
"@getcirrus/pds": patch
---

Passwords may now be 12–1024 characters (previously capped at 72 UTF-8 bytes, which rejected long passphrases with a misleading error). Passwords are pre-hashed with SHA-256 before bcrypt so nothing past byte 72 is silently truncated; existing stored hashes keep verifying, and no configuration change or password reset is required. Validation errors now say whether the password is too short or too long.

Inbound migration `createAccount` no longer fails with "Invalid service JWT signature" when the migrating account's `#atproto` key rotated after this Worker isolate cached its DID document: migration verification always resolves the document fresh and retries once after clearing the cache. No configuration change is required.
