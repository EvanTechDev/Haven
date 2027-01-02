/**
 * PLC directory operations shared by the PDS and the CLI.
 */
import type { Keypair } from "@atproto/crypto";
import { encode } from "@atcute/cbor";
import { create as createCid, toString as cidToString } from "@atcute/cid";
import { isDid, isHandle } from "@atcute/lexicons/syntax";
import { base64url } from "jose";

export const PLC_DIRECTORY = "https://plc.directory";

/**
 * Optional relay (e.g. a Vercel function) that forwards PLC directory
 * requests from egress plc.directory does not block. Worker egress is
 * regularly 525'd by plc.directory's Cloudflare front; when a relay is
 * configured, directory requests go through it first and direct
 * submission / pending retention remain the fallback.
 */
let plcRelay: { url: string; secret: string } | null = null;
export function configurePlcRelay(
	relay: { url?: string; secret?: string } | null,
): void {
	plcRelay =
		relay?.url && relay?.secret
			? { url: relay.url.replace(/\/+$/, ""), secret: relay.secret }
			: null;
}

async function plcFetch(
	url: string,
	init: RequestInit = {},
): Promise<Response> {
	if (plcRelay && url.startsWith(PLC_DIRECTORY)) {
		try {
			const res = await fetch(
				`${plcRelay.url}/api${url.slice(PLC_DIRECTORY.length)}`,
				{
					...init,
					headers: {
						...(init.headers as Record<string, string> | undefined),
						authorization: `Bearer ${plcRelay.secret}`,
					},
				},
			);
			// A relay auth/config failure must not mask the directory:
			// fall through to direct fetch.
			if (res.status !== 401 && res.status !== 404) return res;
		} catch {
			// Relay unreachable; fall through to direct fetch.
		}
	}
	return fetch(url, init);
}

/**
 * Headers for submitting a PLC operation (POST /{did}). An update (any
 * operation with a `prev`) carries `If-Match: *`, which tells the directory
 * the DID already exists, so it is rate-limited per identifier rather than
 * per IP. That matters on Workers, whose egress IPs are shared. A genesis
 * operation (`prev: null`) must not carry it. Directories that predate the
 * header ignore it.
 * https://discourse.atmosphere.community/t/plc-directory-and-rate-limits/1506
 */
export function plcSubmitHeaders(operation: {
	prev?: string | null;
}): Record<string, string> {
	return {
		"Content-Type": "application/json",
		...(typeof operation.prev === "string" ? { "If-Match": "*" } : {}),
	};
}

export interface UnsignedPlcOperation {
	type: "plc_operation";
	prev: string | null;
	rotationKeys: string[];
	verificationMethods: Record<string, string>;
	alsoKnownAs: string[];
	services: Record<string, { type: string; endpoint: string }>;
}

/**
 * Fields a caller can change when asking a PDS to sign an operation.
 * Omitted fields keep their current values.
 */
export type PlcOperationChanges = Partial<
	Pick<
		UnsignedPlcOperation,
		"rotationKeys" | "verificationMethods" | "alsoKnownAs" | "services"
	>
>;

export interface SignedPlcOperation extends UnsignedPlcOperation {
	sig: string;
}

/**
 * Operation types other than plc_operation that can appear in a DID's log:
 * tombstones, and the legacy "create" genesis format.
 */
export interface OtherPlcOperation {
	type: "plc_tombstone" | "create";
	prev: string | null;
	sig: string;
}

export interface PlcAuditLog {
	did: string;
	operation: SignedPlcOperation | OtherPlcOperation;
	cid: string;
	nullified: boolean;
	createdAt: string;
}

export interface CreatePlcIdentityOptions {
	handle: string;
	pdsEndpoint: string;
	signingKey: string;
	rotationKeys: string[];
	signer: Keypair;
	/** Optional #atproto_kem did:key published in the genesis operation. */
	kemKey?: string;
}

/**
 * Construct a new did:plc genesis operation and derive its identifier.
 * The supplied signer must be one of the operation's rotation keys. The
 * caller remains responsible for submitting the operation to PLC Directory
 * and retaining any recovery key material.
 */
export async function createPlcIdentity(
	options: CreatePlcIdentityOptions,
): Promise<{ did: string; operation: SignedPlcOperation }> {
	if (!isHandle(options.handle)) {
		throw new Error("A valid handle is required");
	}
	let endpoint: URL;
	try {
		endpoint = new URL(options.pdsEndpoint);
	} catch {
		throw new Error("A valid PDS endpoint URL is required");
	}
	if (endpoint.protocol !== "https:") {
		throw new Error("The PDS endpoint must use HTTPS");
	}
	if (!options.signingKey.startsWith("did:key:")) {
		throw new Error("The AT Protocol signing key must be a did:key");
	}
	if (
		options.rotationKeys.length === 0 ||
		options.rotationKeys.length > 5 ||
		new Set(options.rotationKeys).size !== options.rotationKeys.length ||
		options.rotationKeys.some((key) => !key.startsWith("did:key:"))
	) {
		throw new Error("One to five unique did:key rotation keys are required");
	}
	const signerDid = options.signer.did();
	if (!options.rotationKeys.includes(signerDid)) {
		throw new Error("The PLC operation signer must be a rotation key");
	}

	const operation = await signOperation(
		{
			type: "plc_operation",
			prev: null,
			rotationKeys: options.rotationKeys,
			verificationMethods: {
				atproto: options.signingKey,
				...(options.kemKey ? { atproto_kem: options.kemKey } : {}),
			},
			alsoKnownAs: [`at://${options.handle}`],
			services: {
				atproto_pds: {
					type: "AtprotoPersonalDataServer",
					endpoint: options.pdsEndpoint,
				},
			},
		},
		options.signer,
	);
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-256", encode(operation)),
	);
	const did = `did:plc:${encodeBase32(digest).slice(0, 24)}`;
	return { did, operation };
}

function canonical(value: unknown): string {
	if (Array.isArray(value)) {
		return `[${value.map(canonical).join(",")}]`;
	}
	if (value && typeof value === "object") {
		const entries = Object.entries(value as Record<string, unknown>)
			.filter(([, v]) => v !== undefined)
			.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
		return `{${entries
			.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`)
			.join(",")}}`;
	}
	return JSON.stringify(value) ?? "null";
}

/**
 * Whether a signed operation's effect is already the DID's published
 * state, making submission a no-op. Migration clients retry
 * submitPlcOperation until it succeeds; when the operation was
 * submitted out of band (or an earlier attempt actually landed), the
 * retry must succeed instead of forwarding again — forwarding from a
 * Worker regularly dies on plc.directory's Cloudflare front (525s),
 * which would otherwise wedge the migration forever.
 *
 * The audit log is authoritative when reachable: the operation is in
 * the log, or the latest operation carries identical content (a
 * re-signed equivalent). When the log is unreachable, fall back to
 * the Slingshot mini-doc: handle, PDS endpoint and signing key all
 * matching the operation means its visible effect is published.
 */
export async function plcOperationLanded(
	did: string,
	operation: SignedPlcOperation,
	plcUrl = PLC_DIRECTORY,
): Promise<boolean> {
	try {
		const res = await plcFetch(
			`${plcUrl}/${encodeURIComponent(did)}/log/audit`,
			{
				headers: {
					accept: "application/json",
					"user-agent": "Haven PDS (atproto; +https://pds2.xyehr.cn)",
				},
				signal: AbortSignal.timeout(5000),
			},
		);
		if (res.ok) {
			const log = (await res.json()) as PlcAuditLog[];
			if (Array.isArray(log)) {
				const live = log.filter((entry) => !entry.nullified);
				if (
					live.some(
						(entry) => canonical(entry.operation) === canonical(operation),
					)
				) {
					return true;
				}
				const latest = live[live.length - 1]?.operation;
				if (latest?.type === "plc_operation") {
					const content = (op: SignedPlcOperation) => ({
						rotationKeys: op.rotationKeys,
						verificationMethods: op.verificationMethods,
						alsoKnownAs: op.alsoKnownAs,
						services: op.services,
					});
					return canonical(content(latest)) === canonical(content(operation));
				}
				return false;
			}
		}
	} catch {
		// Audit log unreachable; fall through to the mini-doc check.
	}
	try {
		const url = new URL(
			"/xrpc/com.bad-example.identity.resolveMiniDoc",
			"https://slingshot.microcosm.blue",
		);
		url.searchParams.set("identifier", did);
		const res = await fetch(url, {
			headers: { accept: "application/json" },
			signal: AbortSignal.timeout(5000),
		});
		if (!res.ok) return false;
		const mini = (await res.json()) as {
			did?: string;
			handle?: string;
			pds?: string;
			signing_key?: string;
		};
		if (mini.did !== did || !mini.pds || !mini.signing_key) return false;
		const endpoint = operation.services?.atproto_pds?.endpoint;
		const signingKey = operation.verificationMethods?.atproto;
		if (!endpoint || !signingKey) return false;
		if (mini.pds !== endpoint) return false;
		if (`did:key:${mini.signing_key}` !== signingKey) return false;
		const firstHandle = operation.alsoKnownAs?.find((uri) =>
			uri.startsWith("at://"),
		);
		// Slingshot reports "handle.invalid" until it re-verifies the
		// handle against DNS, which lags a just-landed operation; that
		// placeholder must not veto an endpoint + signing-key match.
		if (
			firstHandle &&
			mini.handle &&
			mini.handle !== "handle.invalid" &&
			firstHandle !== `at://${mini.handle}`
		) {
			return false;
		}
		return true;
	} catch {
		return false;
	}
}

/**
 * A PLC submission failure. `transient` failures (gateway errors such
 * as the 525s plc.directory's Cloudflare front returns to Worker
 * egress, rate limits, network errors, 200 block pages) say nothing
 * about the operation itself: the signed operation stays valid and
 * can be submitted later from somewhere the directory is reachable.
 * Non-transient failures are the directory rejecting the operation
 * (bad signature, stale prev, ...), which retrying cannot fix.
 */
export class PlcDirectoryError extends Error {
	readonly status: number | undefined;
	readonly transient: boolean;
	constructor(
		message: string,
		options: { status?: number; transient: boolean },
	) {
		super(message);
		this.name = "PlcDirectoryError";
		this.status = options.status;
		this.transient = options.transient;
	}
}

/**
 * Submit a signed PLC operation to the directory.
 * Throws PlcDirectoryError when submission fails. Idempotent: an
 * operation that already landed resolves without forwarding.
 */
export async function submitPlcOperation(
	did: string,
	operation: SignedPlcOperation,
	plcUrl = PLC_DIRECTORY,
): Promise<void> {
	if (!isDid(did) || !did.startsWith("did:plc:")) {
		throw new Error("A valid did:plc identifier is required");
	}
	if (await plcOperationLanded(did, operation, plcUrl)) return;
	let lastError: PlcDirectoryError | null = null;
	for (let attempt = 0; attempt < 4; attempt++) {
		if (attempt > 0) {
			await new Promise((resolve) => setTimeout(resolve, attempt * 1500));
			// It may have landed out of band while forwarding failed.
			if (await plcOperationLanded(did, operation, plcUrl)) return;
		}
		let response: Response;
		try {
			response = await plcFetch(`${plcUrl}/${encodeURIComponent(did)}`, {
				method: "POST",
				headers: plcSubmitHeaders(operation),
				body: JSON.stringify(operation),
			});
		} catch (error) {
			lastError = new PlcDirectoryError(
				error instanceof Error ? error.message : String(error),
				{ transient: true },
			);
			continue;
		}
		const detail = await response.text();
		// plc.directory answers a successful submission with the plain
		// text "OK". A 2xx with any other body is not a submission: the
		// directory sits behind Cloudflare, whose challenge/block pages
		// can return 200 to shared Worker egress IPs without the
		// operation ever reaching the directory. Treating that as
		// success strands the account with no DID and no retained
		// genesis operation to retry.
		if (response.ok && detail.trim() === "OK") return;
		if (response.ok) {
			lastError = new PlcDirectoryError(
				`PLC directory returned ${response.status} without confirming the operation (unexpected body, likely an intermediary block page)`,
				{ status: response.status, transient: true },
			);
			continue;
		}
		lastError = new PlcDirectoryError(
			`PLC directory rejected the operation (${response.status})${detail ? `: ${detail}` : ""}`,
			{
				status: response.status,
				transient: response.status >= 500 || response.status === 429,
			},
		);
		// Only retry transient gateway / rate-limit failures.
		if (!lastError.transient) break;
	}
	// Forwarding failed, but the operation may have landed anyway
	// (submitted out of band, or an attempt reached the directory
	// behind a gateway error). Re-check before reporting failure.
	if (await plcOperationLanded(did, operation, plcUrl)) return;
	throw (
		lastError ??
		new PlcDirectoryError("PLC directory submission failed", {
			transient: true,
		})
	);
}

function encodeBase32(bytes: Uint8Array): string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
	let result = "";
	let buffer = 0;
	let bits = 0;
	for (const byte of bytes) {
		buffer = (buffer << 8) | byte;
		bits += 8;
		while (bits >= 5) {
			bits -= 5;
			result += alphabet[(buffer >>> bits) & 31];
		}
	}
	if (bits > 0) result += alphabet[(buffer << (5 - bits)) & 31];
	return result;
}

/**
 * Set the account's handle in an alsoKnownAs list. Handles are verified
 * against the first at:// entry, so the handle replaces it, or is added
 * first if there is none. Any later copy of the handle is dropped, and
 * other entries are kept.
 */
export function withHandle(alsoKnownAs: string[], handle: string): string[] {
	const aka = `at://${handle}`;
	const first = alsoKnownAs.findIndex((uri) => uri.startsWith("at://"));
	if (first < 0) {
		return [aka, ...alsoKnownAs];
	}
	return alsoKnownAs
		.map((uri, i) => (i === first ? aka : uri))
		.filter((uri, i) => uri !== aka || i === first);
}

/** CID of a signed operation, as plc.directory reports it in the log. */
export async function plcOperationCid(
	operation: SignedPlcOperation,
): Promise<string> {
	return cidToString(await createCid(0x71, encode(operation)));
}

const PLC_FETCH_HEADERS = {
	accept: "application/json",
	"user-agent": "Haven PDS (atproto; +https://pds2.xyehr.cn)",
};

/**
 * Get the most recent non-nullified operation for a DID, or null if the
 * log cannot be fetched.
 *
 * Worker egress to plc.directory is regularly blocked by its
 * Cloudflare front (525s, 429s, 200 block pages), and a bare single
 * fetch made signPlcOperation fail with "Could not fetch current PLC
 * state" mid-migration. Retry transient failures with a descriptive
 * User-Agent, then fall back to /log/last (the latest operation only,
 * CID computed locally). A Slingshot mini-doc cannot substitute here:
 * it carries no prev CID or rotation keys, so no valid update
 * operation can be built from it. Callers that host the account
 * should additionally cache the last operation they saw (see
 * resolveLatestPlcOperation in tenant-admin) for when the directory
 * is unreachable from the Worker at all.
 */
export async function getLatestPlcOperation(
	did: string,
	plcUrl = PLC_DIRECTORY,
): Promise<PlcAuditLog | null> {
	for (let attempt = 0; attempt < 3; attempt++) {
		if (attempt > 0) {
			await new Promise((resolve) => setTimeout(resolve, attempt * 500));
		}
		try {
			const res = await plcFetch(`${plcUrl}/${did}/log/audit`, {
				headers: PLC_FETCH_HEADERS,
				signal: AbortSignal.timeout(5000),
			});
			if (res.ok) {
				const log = (await res.json()) as PlcAuditLog[];
				if (Array.isArray(log)) {
					return log.filter((op) => !op.nullified).pop() ?? null;
				}
				// 200 with a non-log body is an intermediary block page.
				continue;
			}
			if (res.status < 500 && res.status !== 429) break;
		} catch {
			// Network failure / timeout / unparseable body; retry.
		}
	}
	try {
		const res = await plcFetch(`${plcUrl}/${did}/log/last`, {
			headers: PLC_FETCH_HEADERS,
			signal: AbortSignal.timeout(5000),
		});
		if (!res.ok) return null;
		const operation = (await res.json()) as SignedPlcOperation;
		if (operation?.type !== "plc_operation" || !operation.sig) return null;
		return {
			did,
			operation,
			cid: await plcOperationCid(operation),
			nullified: false,
			createdAt: "",
		};
	} catch {
		return null;
	}
}

/**
 * Sign a PLC operation: DAG-CBOR encode the unsigned operation, sign the
 * bytes, and attach the signature as base64url.
 */
export async function signOperation(
	op: UnsignedPlcOperation,
	keypair: Keypair,
): Promise<SignedPlcOperation> {
	const sig = await keypair.sign(encode(op));
	return { ...op, sig: base64url.encode(sig) };
}
