/**
 * Request-body size limits. JSON/form bodies are small by nature; the two
 * bulk endpoints (blob upload, CAR import) get their own ceilings. The
 * content-length gate runs before routing so an oversized body is refused
 * without being read; bulk handlers additionally stream with a hard cap
 * for chunked bodies that carry no content-length.
 */

export const MAX_JSON_BODY_BYTES = 1024 * 1024;
/** applyWrites batches (≤200 records) legitimately exceed 1 MiB. */
export const MAX_REPO_WRITE_BODY_BYTES = 8 * 1024 * 1024;
export const DEFAULT_BLOB_UPLOAD_LIMIT_BYTES = 60 * 1024 * 1024;
export const MAX_CAR_IMPORT_BYTES = 100 * 1024 * 1024;

export function blobUploadLimitBytes(env: {
	BLOB_UPLOAD_LIMIT_BYTES?: string;
}): number {
	const parsed = Number(env.BLOB_UPLOAD_LIMIT_BYTES);
	return Number.isFinite(parsed) && parsed > 0
		? Math.floor(parsed)
		: DEFAULT_BLOB_UPLOAD_LIMIT_BYTES;
}

export function blobQuotaBytes(env: { BLOB_QUOTA_BYTES?: string }): number {
	const parsed = Number(env.BLOB_QUOTA_BYTES);
	// Default per-account quota: 10 GiB of tracked blobs. Set
	// BLOB_QUOTA_BYTES=0 to disable (unlimited).
	if (env.BLOB_QUOTA_BYTES !== undefined && parsed === 0) return 0;
	return Number.isFinite(parsed) && parsed > 0
		? Math.floor(parsed)
		: 10 * 1024 * 1024 * 1024;
}

/** Body-size ceiling for a path, by endpoint class. */
export function maxBodyBytesForPath(
	path: string,
	env: { BLOB_UPLOAD_LIMIT_BYTES?: string },
): number {
	if (path.endsWith("/com.atproto.repo.uploadBlob")) {
		return blobUploadLimitBytes(env);
	}
	if (path.endsWith("/com.atproto.repo.importRepo")) {
		return MAX_CAR_IMPORT_BYTES;
	}
	if (
		path.endsWith("/com.atproto.repo.applyWrites") ||
		path.endsWith("/com.atproto.repo.createRecord") ||
		path.endsWith("/com.atproto.repo.putRecord") ||
		path.includes("/com.atproto.space.") ||
		path.includes("/com.atproto.memberspace.")
	) {
		return MAX_REPO_WRITE_BODY_BYTES;
	}
	return MAX_JSON_BODY_BYTES;
}

export class BodyTooLargeError extends Error {
	constructor(readonly limit: number) {
		super(`Request body exceeds maximum of ${limit} bytes`);
		this.name = "BodyTooLargeError";
	}
}

/**
 * Read a request body with a hard cap, aborting as soon as the cap is
 * exceeded instead of buffering an unbounded body first.
 */
export async function readBodyWithLimit(
	request: Request,
	limit: number,
): Promise<Uint8Array> {
	const declared = Number(request.headers.get("Content-Length"));
	if (Number.isFinite(declared) && declared > limit) {
		throw new BodyTooLargeError(limit);
	}
	if (!request.body) return new Uint8Array(0);
	// Preallocate from Content-Length when present: a 60 MB video upload
	// then holds one contiguous buffer instead of keeping every chunk plus
	// the final copy alive at once (which can hit the Workers memory cap).
	const expected =
		Number.isFinite(declared) && declared > 0 ? Math.floor(declared) : 0;
	const reader = request.body.getReader();
	if (expected > 0 && expected <= limit) {
		const out = new Uint8Array(expected);
		let total = 0;
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (total + value.length > limit) {
				await reader.cancel().catch(() => {});
				throw new BodyTooLargeError(limit);
			}
			if (total + value.length > out.length) {
				// Server saw fewer bytes declared than the actual body: fall
				// back to the chunked path for the remainder.
				const chunks: Uint8Array[] = [out.subarray(0, total), value];
				total += value.length;
				for (;;) {
					const next = await reader.read();
					if (next.done) break;
					total += next.value.length;
					if (total > limit) {
						await reader.cancel().catch(() => {});
						throw new BodyTooLargeError(limit);
					}
					chunks.push(next.value);
				}
				const combined = new Uint8Array(total);
				let offset = 0;
				for (const chunk of chunks) {
					combined.set(chunk, offset);
					offset += chunk.length;
				}
				return combined;
			}
			out.set(value, total);
			total += value.length;
		}
		return total === out.length ? out : out.slice(0, total);
	}
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.length;
		if (total > limit) {
			await reader.cancel().catch(() => {});
			throw new BodyTooLargeError(limit);
		}
		chunks.push(value);
	}
	const out = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		out.set(chunk, offset);
		offset += chunk.length;
	}
	return out;
}
