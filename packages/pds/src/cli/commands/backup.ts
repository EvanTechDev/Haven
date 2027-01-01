/**
 * Blob-inclusive backup of one account: repository CAR + all repo blobs +
 * manifest with SHA-256 checksums. Secrets (signing key, JWT secret,
 * password hash, admin token) are deliberately NOT included.
 */
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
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
			`Refusing unsafe blob CID for filename: ${JSON.stringify(cid)}`,
		);
	}
	return cid;
}

export const backupCommand = defineCommand({
	meta: {
		name: "backup",
		description:
			"Back up repository CAR and all repo blobs with checksums (secrets excluded)",
	},
	args: {
		out: {
			type: "string",
			description: "Output directory (must not already exist unless --force)",
		},
		force: {
			type: "boolean",
			description: "Replace an existing output directory",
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
		if (!did) {
			console.error(
				pc.red("Error:"),
				"No DID configured. Run 'pds init' first.",
			);
			process.exit(1);
		}
		const stamp = new Date().toISOString().replace(/[:.]/g, "-");
		const finalDir = resolve(
			args.out ??
				`backup-${(config.HANDLE || did).replace(/[^A-Za-z0-9._-]/g, "_")}-${stamp}`,
		);
		if (existsSync(finalDir) && !args.force) {
			console.error(
				pc.red("Error:"),
				`Output path already exists: ${finalDir}. Pass --force to replace it.`,
			);
			process.exit(1);
		}
		await mkdir(dirname(finalDir), { recursive: true });
		const tempDir = await mkdtemp(join(dirname(finalDir), ".pds-backup-"));
		const client = new PDSClient(baseUrl, config.AUTH_TOKEN);
		try {
			console.log(pc.bold("Cirrus PDS backup"));
			console.log(`  source: ${baseUrl}`);
			console.log(`  did:    ${did}`);

			const repoBytes = await client.getRepo(did);
			const repoHash = sha256(repoBytes);
			await writeFile(join(tempDir, "repo.car"), repoBytes);
			console.log(
				`  repo:   ${repoBytes.length} bytes (sha256 ${repoHash.slice(0, 12)}…)`,
			);

			let repoStatus: { head?: string | null; rev?: string | null } = {};
			try {
				const res = await fetch(
					new URL(
						`/xrpc/com.atproto.sync.getRepoStatus?did=${encodeURIComponent(did)}`,
						baseUrl,
					),
				);
				if (res.ok) repoStatus = (await res.json()) as typeof repoStatus;
			} catch {
				// Status metadata is best-effort; the CAR itself is verified by hash.
			}

			const cids: string[] = [];
			let cursor: string | undefined;
			const seenCursors = new Set<string>();
			for (;;) {
				const page = await client.listBlobs(did, cursor);
				cids.push(...(page.cids ?? []));
				if (!page.cursor || seenCursors.has(page.cursor)) break;
				seenCursors.add(page.cursor);
				cursor = page.cursor;
			}
			const uniqueCids = [...new Set(cids)];
			await mkdir(join(tempDir, "blobs"), { recursive: true });
			const blobs: Array<{
				cid: string;
				size: number;
				sha256: string;
				contentType: string;
			}> = [];
			let totalBlobBytes = 0;
			for (const cid of uniqueCids) {
				const name = safeBlobName(cid);
				const { bytes, mimeType } = await client.getBlob(did, cid);
				const hash = sha256(bytes);
				await writeFile(join(tempDir, "blobs", name), bytes);
				blobs.push({
					cid,
					size: bytes.length,
					sha256: hash,
					contentType: mimeType,
				});
				totalBlobBytes += bytes.length;
			}
			const manifest = {
				formatVersion: 1,
				createdAt: new Date().toISOString(),
				did,
				handle: config.HANDLE ?? null,
				pdsHostname: config.PDS_HOSTNAME ?? null,
				repo: {
					file: "repo.car",
					bytes: repoBytes.length,
					sha256: repoHash,
					head: repoStatus.head ?? null,
					rev: repoStatus.rev ?? null,
				},
				blobs,
				excluded: [
					"signing key",
					"JWT secret",
					"password hash",
					"admin token",
					"account email/session/TOTP state",
					"Spaces data and non-repo Durable Object state",
				],
			};
			await writeFile(
				join(tempDir, "manifest.json"),
				JSON.stringify(manifest, null, 2) + "\n",
			);
			if (existsSync(finalDir))
				await rm(finalDir, { recursive: true, force: true });
			await rename(tempDir, finalDir);
			console.log(
				pc.green(
					`Backup complete: ${finalDir} (${blobs.length} blobs, ${totalBlobBytes} bytes)`,
				),
			);
			console.log(
				pc.dim(
					"Signing key/secrets are NOT included. Back them up separately in a secret manager.",
				),
			);
		} catch (err) {
			await rm(tempDir, { recursive: true, force: true }).catch(() => {});
			console.error(
				pc.red("Backup failed:"),
				err instanceof Error ? err.message : err,
			);
			process.exit(1);
		}
	},
});
