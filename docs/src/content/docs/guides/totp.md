---
title: Set up TOTP two-factor authentication
description: Enroll an authenticator app, manage backup codes, and recover from a lost device.
---

Cirrus supports TOTP (authenticator app) as a second factor for password logins. App passwords are intentionally exempt from TOTP, matching the reference PDS model.

## Enroll

```bash
bunx pds totp setup
# add the printed secret/otpauth URI to your authenticator
bunx pds totp enable --code 123456
```

`enable` prints ten one-time backup codes. They are shown once and only hashes are stored — store them offline. Enrollment expires after 10 minutes.

## Check and disable

```bash
bunx pds totp status
bunx pds totp disable   # asks for password + TOTP or backup code
```

## Lost authenticator (single-user operator recovery)

If you still have the static `AUTH_TOKEN` or a password session and the account password:

```bash
bunx pds totp reset
```

This calls `gg.mk.experimental.adminResetTotp`, which requires a full-trust credential (static token or password session; never an app password or OAuth token) plus the account password. It clears TOTP so you can sign in and enroll again.

For multi-tenant deployments use the admin console or:

```bash
bunx pds admin reset-totp --did did:plc:...
```

## Web API

The non-standard XRPC methods are:

- `com.atproto.server.setupTotp`
- `com.atproto.server.enableTotp`
- `com.atproto.server.disableTotp`
- `com.atproto.server.getTotpStatus`

All require a full password session; app passwords and OAuth tokens cannot enroll, disable or inspect TOTP. Failed attempts are rate-limited with a 5-failure / 5-minute lockout, backup codes are single-use, and TOTP time-step replay is rejected.
