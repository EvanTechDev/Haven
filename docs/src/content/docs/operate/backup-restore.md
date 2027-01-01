---
title: Backup and restore
description: Back up repository CAR and blobs with checksums, and restore them to a configured PDS account.
---

`pds backup` produces a self-verifying backup directory containing the repository CAR, every listed repo blob, and a manifest with SHA-256 hashes. `pds restore` verifies that directory and imports it into a PDS account configured with the same DID.

## Important limitations

A backup contains:

- `repo.car` — repository records, commits and MST blocks.
- `blobs/<cid>` — repo blob bytes listed by `com.atproto.sync.listBlobs`.
- `manifest.json` — format version, DID/handle metadata, repo head/rev, blob sizes/hashes/content types, and the list of exclusions.

It does **not** contain secrets or non-repo state:

- signing key, JWT secret, password hash, admin token;
- account email, sessions, TOTP state, app-password records;
- directory invites, tenant token index, or Spaces data/DO state;
- staged blobs not referenced through `listBlobs`.

Back up the signing key and secrets separately in a secret manager. Restoring data does not restore the signing key: configure the target Worker with the original DID, handle and signing key before allowing writes.

## Backup

```bash
bunx pds backup --out backups/account-2026-01-01
```

The command writes into a temporary directory and renames it into place only after every file and hash is written. Unsafe blob CID filenames are rejected. Use `--force` to replace an existing output directory. It works against public sync reads using the configured PDS URL and DID; auth is read from local config if present but never persisted in the backup.

## Restore

```bash
bunx pds restore --from backups/account-2026-01-01
```

Restore steps:

1. Validate the manifest, repo CAR and every blob size/SHA-256 before touching the target.
2. Refuse if the backup DID does not match the configured DID.
3. Refuse if the target already has a repo commit unless `--force` is passed; the tool never wipes live data automatically.
4. Import the CAR with `com.atproto.repo.importRepo`.
5. Upload each blob with `com.atproto.repo.uploadBlob` and verify the returned CID.
6. Check `com.atproto.repo.listMissingBlobs` until no blobs are missing.

Large backups are processed blob-by-blob; watch `BLOB_UPLOAD_LIMIT_BYTES` and `BLOB_QUOTA_BYTES` on the target. `pds backup`/`pds restore` cover one account at a time; multi-tenant all-account orchestration and scheduled snapshots are not included.

## Related pages

- [Deploy checklist](/operate/deploy-checklist/)
- [Back up your signing key](/guides/back-up-signing-key/)
