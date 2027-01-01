import type { Context } from "hono";
import { isDid, isNsid, isRecordKey } from "@atcute/lexicons/syntax";
import type { AccountDurableObject } from "../account-do.js";
import type { AppEnv } from "../types.js";
import { detectContentType } from "../format.js";
import { isInlineSafeMime, isValidBlobCid } from "../repo/blobs.js";

/**
 * Sync reads refuse deactivated / taken-down repos (getRepoStatus and
 * listRepos still report them, with status). Returns the error
 * response, or null when the repo may be read.
 */
async function checkRepoReadable(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response | null> {
	const status = await accountDO.repo().getAccountStatus();
	if (status.active) return null;
	return c.json(
		{
			error: "RepoDeactivated",
			message: "Repository is not active",
			status: status.status ?? "deactivated",
		},
		400,
	);
}

export async function getRepo(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const did = c.req.query("did");

	if (!did) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: did",
			},
			400,
		);
	}

	// Validate DID format
	if (!isDid(did)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid DID format" },
			400,
		);
	}

	if (did !== c.env.DID) {
		return c.json(
			{
				error: "RepoNotFound",
				message: `Repository not found for DID: ${did}`,
			},
			404,
		);
	}

	const inactive = await checkRepoReadable(c, accountDO);
	if (inactive) return inactive;
	// Stream through the DO's fetch handler to avoid buffering the entire CAR
	return accountDO.fetch(
		new Request("https://do/xrpc/com.atproto.sync.getRepo"),
	);
}

export async function getRepoStatus(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const did = c.req.query("did");

	if (!did) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: did",
			},
			400,
		);
	}

	// Validate DID format
	if (!isDid(did)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid DID format" },
			400,
		);
	}

	if (did !== c.env.DID) {
		return c.json(
			{
				error: "RepoNotFound",
				message: `Repository not found for DID: ${did}`,
			},
			404,
		);
	}

	const [data, status] = await Promise.all([
		accountDO.repo().getStatus(),
		accountDO.repo().getAccountStatus(),
	]);

	if (status.active) {
		return c.json({
			did: data.did,
			active: true,
			rev: data.rev,
		});
	}

	return c.json({
		did: data.did,
		active: false,
		status: status.status ?? "deactivated",
	});
}

export async function listRepos(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const limitParam = Number(c.req.query("limit"));
	const limit =
		Number.isFinite(limitParam) && limitParam > 0
			? Math.min(Math.floor(limitParam), 1000)
			: 500;
	const cursor = c.req.query("cursor");
	const [data, status] = await Promise.all([
		accountDO.repo().getStatus(),
		accountDO.repo().getAccountStatus(),
	]);
	// Single repo: it is on the first page unless the cursor already
	// passed it.
	if (cursor && cursor >= data.did) return c.json({ repos: [] });
	return c.json({
		repos: [
			{
				did: data.did,
				head: data.head,
				rev: data.rev,
				active: status.active,
				...(status.active ? {} : { status: status.status ?? "deactivated" }),
			},
		].slice(0, limit),
	});
}

export async function getLatestCommit(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const did = c.req.query("did");

	if (!did) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: did",
			},
			400,
		);
	}

	// Validate DID format
	if (!isDid(did)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid DID format" },
			400,
		);
	}

	if (did !== c.env.DID) {
		return c.json(
			{
				error: "RepoNotFound",
				message: `Repository not found for DID: ${did}`,
			},
			404,
		);
	}

	const [data, status] = await Promise.all([
		accountDO.repo().getStatus(),
		accountDO.repo().getAccountStatus(),
	]);

	if (!status.active) {
		return c.json(
			{ error: "RepoDeactivated", message: "Repository has been deactivated" },
			400,
		);
	}

	return c.json({ cid: data.head, rev: data.rev });
}

export async function listBlobs(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const did = c.req.query("did");

	if (!did) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: did",
			},
			400,
		);
	}

	// Validate DID format
	if (!isDid(did)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid DID format" },
			400,
		);
	}

	if (did !== c.env.DID) {
		return c.json(
			{
				error: "RepoNotFound",
				message: `Repository not found for DID: ${did}`,
			},
			404,
		);
	}

	const inactive = await checkRepoReadable(c, accountDO);
	if (inactive) return inactive;
	// Check if blob storage is configured
	if (!c.env.BLOBS) {
		// No blobs configured, return empty list
		return c.json({ cids: [] });
	}

	// List blobs from R2 with prefix. The delimiter keeps nested key
	// namespaces (`${did}/staged/`, `${did}/space/…`) out of the public
	// listing — only promoted blobs at `${did}/${cid}` are enumerable.
	const prefix = `${did}/`;
	const cursor = c.req.query("cursor");
	const limitParam = Number(c.req.query("limit"));
	const limit =
		Number.isFinite(limitParam) && limitParam > 0
			? Math.min(Math.floor(limitParam), 1000)
			: 500;

	const listed = await c.env.BLOBS.list({
		prefix,
		delimiter: "/",
		limit,
		cursor: cursor || undefined,
	});

	// Extract CIDs from keys (keys are "${did}/${cid}")
	const cids = listed.objects
		.map((obj) => obj.key.slice(prefix.length))
		.filter(isValidBlobCid);

	const result: { cids: string[]; cursor?: string } = { cids };
	if (listed.truncated && listed.cursor) {
		result.cursor = listed.cursor;
	}

	return c.json(result);
}

export async function getBlocks(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const did = c.req.query("did");
	const cidsParam = c.req.queries("cids");

	if (!did) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: did",
			},
			400,
		);
	}

	if (!cidsParam || cidsParam.length === 0) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: cids",
			},
			400,
		);
	}

	// Validate DID format
	if (!isDid(did)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid DID format" },
			400,
		);
	}

	if (did !== c.env.DID) {
		return c.json(
			{
				error: "RepoNotFound",
				message: `Repository not found for DID: ${did}`,
			},
			404,
		);
	}

	if (cidsParam.length > 500) {
		return c.json(
			{ error: "InvalidRequest", message: "Too many cids (max 500)" },
			400,
		);
	}
	const inactive = await checkRepoReadable(c, accountDO);
	if (inactive) return inactive;
	let carBytes: Uint8Array;
	try {
		carBytes = await accountDO.repo().getBlocks(cidsParam);
	} catch {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid CID in cids" },
			400,
		);
	}

	return new Response(carBytes, {
		status: 200,
		headers: {
			"Content-Type": "application/vnd.ipld.car",
			"Content-Length": carBytes.length.toString(),
		},
	});
}

export async function getBlob(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const did = c.req.query("did");
	const cid = c.req.query("cid");

	if (!did || !cid) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameters: did, cid",
			},
			400,
		);
	}
	if (!isDid(did)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid DID format" },
			400,
		);
	}
	// Strict CID shape before the value reaches an R2 key: a crafted
	// cid (`staged/…`, `space/…`, `../<other-did>/…`) must never
	// traverse out of this repo's public blob prefix.
	if (!isValidBlobCid(cid)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid blob CID" },
			400,
		);
	}
	if (did !== c.env.DID) {
		return c.json(
			{
				error: "RepoNotFound",
				message: `Repository not found for DID: ${did}`,
			},
			404,
		);
	}
	const inactive = await checkRepoReadable(c, accountDO);
	if (inactive) return inactive;
	if (!c.env.BLOBS) {
		return c.json(
			{
				error: "ServiceUnavailable",
				message: "Blob storage is not configured",
			},
			503,
		);
	}

	const blob = await c.env.BLOBS.get(`${did}/${cid}`);
	if (!blob) {
		return c.json(
			{ error: "BlobNotFound", message: `Blob not found: ${cid}` },
			404,
		);
	}

	let contentType = blob.httpMetadata?.contentType;
	let body: ReadableStream = blob.body;
	if (!contentType || contentType === "*/*") {
		const [headerStream, bodyStream] = blob.body.tee();
		const reader = headerStream.getReader();
		const { value: headerBytes } = await reader.read();
		reader.releaseLock();
		contentType =
			headerBytes && headerBytes.length >= 12
				? (detectContentType(headerBytes) ?? "application/octet-stream")
				: "application/octet-stream";
		body = bodyStream;
	}
	// Never serve an active content type inline from the PDS origin,
	// whatever was stored before the upload whitelist existed.
	const inlineSafe = isInlineSafeMime(contentType);
	return new Response(body, {
		status: 200,
		headers: {
			"Content-Type": inlineSafe ? contentType : "application/octet-stream",
			"Content-Length": blob.size.toString(),
			"Content-Disposition": inlineSafe ? "inline" : "attachment",
			"X-Content-Type-Options": "nosniff",
			"Content-Security-Policy": "default-src 'none'; sandbox",
			"Cache-Control": "public, max-age=31536000, immutable",
		},
	});
}

export async function getRecord(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const did = c.req.query("did");
	const collection = c.req.query("collection");
	const rkey = c.req.query("rkey");

	if (!did) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: did",
			},
			400,
		);
	}

	if (!collection) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: collection",
			},
			400,
		);
	}

	if (!rkey) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: rkey",
			},
			400,
		);
	}

	// Validate DID format
	if (!isDid(did)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid DID format" },
			400,
		);
	}

	// Validate collection is an NSID
	if (!isNsid(collection)) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Invalid collection format (must be NSID)",
			},
			400,
		);
	}

	// Validate rkey format
	if (!isRecordKey(rkey)) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid rkey format" },
			400,
		);
	}

	// Check if this is our DID
	if (did !== c.env.DID) {
		return c.json(
			{
				error: "RepoNotFound",
				message: `Repository not found for DID: ${did}`,
			},
			404,
		);
	}

	const inactive = await checkRepoReadable(c, accountDO);
	if (inactive) return inactive;
	try {
		const carBytes = await accountDO.repo().getRecordProof(collection, rkey);

		return new Response(carBytes, {
			status: 200,
			headers: {
				"Content-Type": "application/vnd.ipld.car",
				"Content-Length": carBytes.length.toString(),
			},
		});
	} catch (err) {
		// The proof CAR will still be returned even if the record doesn't exist
		// (to prove non-existence), so errors here indicate storage issues
		console.error("Error getting record proof:", err);
		return c.json(
			{
				error: "InternalServerError",
				message: "Failed to get record proof",
			},
			500,
		);
	}
}
