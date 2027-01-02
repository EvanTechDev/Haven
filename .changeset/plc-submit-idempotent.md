---
"@getcirrus/pds": patch
---

submitPlcOperation is now idempotent: if the signed operation already landed in PLC (checked via the audit log, with a Slingshot mini-doc fallback when plc.directory is unreachable from the Worker), submission succeeds without forwarding again, so migration clients retrying after an out-of-band submission no longer wedge on plc.directory 525s.
