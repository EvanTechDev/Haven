---
"@getcirrus/pds": patch
---

Multi-tenant `com.atproto.server.createAccount` now supports inbound account migration: when the request carries an existing `did:plc` plus a service-auth JWT from the account's current PDS (audience `did:web:<your PDS hostname>`, bound to `com.atproto.server.createAccount`), the existing DID is bound to this PDS in a deactivated, migration-pending state instead of minting a new DID. Migration tools such as PDSmoover can then import the repo, move the PLC identity, and call `activateAccount`. No configuration change is required.

Fix: migration tenants now actually start deactivated (the tenant `INITIAL_ACTIVE` override never reached the account Durable Object, and `createAccount` lazily created an empty genesis repo via `describeRepo`), so `importRepo` no longer fails with "Repository already exists" during PDSmoover migrations. Importing over an active but empty genesis repo is also allowed and leaves the account deactivated until `activateAccount`.
