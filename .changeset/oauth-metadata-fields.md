---
"@getcirrus/oauth-provider": patch
---

OAuth authorization server metadata now advertises `protected_resources`,
`revocation_endpoint`, `prompt_values_supported`, and the request-uri
support flags, matching what reference PDS deployments publish. Some
clients probe these fields before starting OAuth and treated their
absence as the server not offering the access they need. No
configuration change is required.
