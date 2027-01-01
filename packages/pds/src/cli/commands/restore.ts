/**
 * Restore a backup directory produced by `pds backup` into a configured
 * PDS account: importRepo + uploadBlob + listMissingBlobs verification.
 *
 * The target account must be configured with the original DID (and, for
 * future writes, the original signing key). Restore refuses to overwrite
 * a non-empty repo unless --force is explicitly passed.
 */
import { createHash } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { defineCommand } from "citty";
import pc from "picocolors";
import { getVars } from "../utils/wrangler.js";
import { readDevVars } from "../utils/dotenv.js";
import { getTargetUrl } from "../utils/cli-helpers.js";
import { PDSClient } from "../utils/pds-client.js";

function sha256(bytes: Uint8Array): string {
	return createHash("sha256").update(bytes).digest("hex");
}

function safeBlobName(cid: string): string {
	if (
		typeof cid !== "string" ||
		!cid ||
		cid.length > 200 ||
		cid.startsWith(".") ||
		cid.includes("..") ||
		!/^[A-Za-z0-9._~-]+$/.test(cid)
	) {
		throw new Error(
			`Refusing unsafe blob CID in manifest: ${JSON.stringify(cid)}`,
		);
	}
	return cid;
}

interface Manifest {
	formatVersion: number;
	createdAt: string;
	did: string;
	handle?: string | null;
	pdsHostname?: string | null;
	repo: {
		file: string;
		bytes: number;
		sha256: string;
		head?: string | null;
		rev?: string | null;
	};
	blobs: Array<{
		cid: string;
		size: number;
		sha256: string;
		contentType?: string;
	}>;
}

export const restoreCommand = defineCommand({
	meta: {
		name: "restore",
		description:
			"Verify a backup directory and restore its repo CAR and blobs to this PDS account",
	},
	args: {
		from: {
			type: "string",
			description: "Backup directory created by `pds backup`",
			required: true,
		},
		force: {
			type: "boolean",
			description: "Allow restore into a target repo that already has a commit",
			default: false,
		},
		dev: {
			type: "boolean",
			description: "Target local development server instead of production",
			default: false,
		},
	},
	async run({ args }) {
		const config = { ...readDevVars(), ...getVars() };
		let baseUrl: string;
		try {
			baseUrl = getTargetUrl(!!args.dev, config.PDS_HOSTNAME);
		} catch (err) {
			console.error(
				pc.red("Error:"),
				err instanceof Error ? err.message : "Configuration error",
			);
			process.exit(1);
		}
		const did = config.DID;
		const authToken = config.AUTH_TOKEN;
		if (!did || !authToken) {
			console.error(
				pc.red("Error:"),
				"No DID or AUTH_TOKEN configured. Run 'pds init' first.",
			);
			process.exit(1);
		}
		const dir = resolve(args.from);
		try {
			const manifestPath = join(dir, "manifest.json");
			const manifest = JSON.parse(
				await readFile(manifestPath, "utf8"),
			) as Manifest;
			if (manifest.formatVersion !== 1) {
				throw new Error(
					`Unsupported backup formatVersion: ${manifest.formatVersion}`,
				);
			}
			if (manifest.did !== did) {
				throw new Error(
					`Backup DID ${manifest.did} does not match configured DID ${did}. Restore only into the same identity.`,
				);
			}
			if (manifest.repo.file !== "repo.car") {
				throw new Error("Unsupported repo file name in manifest");
			}
			const repoPath = join(dir, "repo.car");
			const repoStat = await stat(repoPath);
			if (repoStat.size !== manifest.repo.bytes) {
				throw new Error("repo.car size mismatch");
			}
			const repoBytes = new Uint8Array(await readFile(repoPath));
			if (sha256(repoBytes) !== manifest.repo.sha256) {
				throw new Error("repo.car sha256 mismatch");
			}
			const blobPayloads: Array<{
				cid: string;
				bytes: Uint8Array;
				contentType: string;
			}> = [];
			for (const blob of manifest.blobs) {
				const name = safeBlobName(blob.cid);
				const bytes = new Uint8Array(await readFile(join(dir, "blobs", name)));
				if (bytes.length !== blob.size) {
					throw new Error(`Blob ${blob.cid} size mismatch`);
				}
				if (sha256(bytes) !== blob.sha256) {
					throw new Error(`Blob ${blob.cid} sha256 mismatch`);
				}
				blobPayloads.push({
					cid: blob.cid,
					bytes,
					contentType: blob.contentType || "application/octet-stream",
				});
			}

			const client = new PDSClient(baseUrl, authToken);
			let status: Awaited<ReturnType<PDSClient["getAccountStatus"]>> | null =
				null;
			try {
				status = await client.getAccountStatus();
			} catch {
				// Account status may fail before repo init; restore will surface API errors.
			}
			if (status?.repoCommit && !args.force) {
				throw new Error(
					"Target repo already has a commit. Refusing to overwrite; pass --force only if you are sure the target is replaceable.",
				);
			}

			console.log(pc.bold("Cirrus PDS restore"));
			console.log(
				`  backup: ${manifest.createdAt} (${blobPayloads.length} blobs)`,
			);
			console.log("  importing repository CAR…");
			await client.importRepo(repoBytes);

			for (const blob of blobPayloads) {
				console.log(
					`  uploading blob ${blob.cid} (${blob.bytes.length} bytes)…`,
				);
				const ref = await client.uploadBlob(blob.bytes, blob.contentType);
				const returnedCid = ref?.ref?.$link;
				if (returnedCid && returnedCid !== blob.cid) {
					throw new Error(
						`Blob ${blob.cid} uploaded as unexpected CID ${returnedCid}`,
					);
				}
			}

			let missing = 0;
			let cursor: string | undefined;
			for (;;) {
				const page = await client.listMissingBlobs(100, cursor);
				missing += page.blobs.length;
				if (!page.cursor) break;
				cursor = page.cursor;
			}
			if (missing > 0) {
				throw new Error(
					`Restore finished but ${missing} blob(s) are still missing`,
				);
			}
			const after = await client.getAccountStatus().catch(() => null);
			console.log(
				pc.green("Restore complete: repo imported and all blobs verified."),
			);
			if (after?.repoCommit) console.log(`  head: ${after.repoCommit}`);
			if (after?.repoRev) console.log(`  rev:  ${after.repoRev}`);
			console.log(
				pc.dim(
					"Ensure the target Worker is configured with the original signing key, DID, handle and secrets before writing.",
				),
			);
		} catch (err) {
			console.error(
				pc.red("Restore failed:"),
				err instanceof Error ? err.message : err,
			);
			process.exit(1);
		}
	},
});
