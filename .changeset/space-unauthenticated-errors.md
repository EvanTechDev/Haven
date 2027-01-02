---
"@getcirrus/pds": patch
"@getcirrus/spaces": patch
---

Unauthenticated `com.atproto.space.*` and `com.atproto.memberspace.*`
calls now answer with the reference PDS error shapes: session endpoints
return `401 AuthMissing` ("Authentication Required"), notification
endpoints return `401 MissingJwt` ("missing jwt"), and credential-only
endpoints return `401 MissingJwt` ("missing space credential").
Malformed or unsupported authorization headers and unverifiable bearer
tokens likewise match the reference (`InvalidToken` / `invalid_token`).
Clients that probe a PDS before OAuth no longer see tenant-routing or
bespoke auth messages. No configuration change is required.

`com.atproto.space.authorizeSpaceSync` now validates its body before
tenant routing, answering `400 InvalidRequest` with
`Missing required key "space" at $` / `Missing required key
"credentialKey" at $` exactly like the reference PDS, including for
space authorities this host does not serve. Clients that probe Spaces
support with an empty body (e.g. Comail) now detect support correctly.
