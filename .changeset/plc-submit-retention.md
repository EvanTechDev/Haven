---
"@getcirrus/pds": patch
---

submitPlcOperation now retries transient plc.directory failures and only treats a plain-text OK as success; a failed signed operation is retained for admin retry/export instead of being lost.
