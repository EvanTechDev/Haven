/**
 * PLC directory operations shared by the PDS and the CLI.
 */
import type { Keypair } from "@atproto/crypto";
import { encode } from "@atcute/cbor";
import { isDid, isHandle } from "@atcute/lexicons/syntax";
import { base64url } from "jose";

export const PLC_DIRECTORY = "https://plc.directory";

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

/**
 * Submit a signed PLC operation to the directory.
 * Throws when the directory rejects the operation.
 */
export async function submitPlcOperation(
	did: string,
	operation: SignedPlcOperation,
	plcUrl = PLC_DIRECTORY,
): Promise<void> {
	if (!isDid(did) || !did.startsWith("did:plc:")) {
		throw new Error("A valid did:plc identifier is required");
	}
	let lastError: Error | null = null;
	for (let attempt = 0; attempt < 4; attempt++) {
		if (attempt > 0) {
			await new Promise((resolve) => setTimeout(resolve, attempt * 1500));
		}
		let response: Response;
		try {
			response = await fetch(`${plcUrl}/${encodeURIComponent(did)}`, {
				method: "POST",
				headers: plcSubmitHeaders(operation),
				body: JSON.stringify(operation),
			});
		} catch (error) {
			lastError = error instanceof Error ? error : new Error(String(error));
			continue;
		}
		if (response.ok) return;
		const detail = await response.text();
		lastError = new Error(
			`PLC directory rejected the operation (${response.status})${detail ? `: ${detail}` : ""}`,
		);
		// Only retry transient gateway / rate-limit failures.
		if (response.status < 500) break;
	}
	throw lastError ?? new Error("PLC directory submission failed");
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

/**
 * Get the most recent non-nullified operation for a DID, or null if the
 * log cannot be fetched.
 */
export async function getLatestPlcOperation(
	did: string,
	plcUrl = PLC_DIRECTORY,
): Promise<PlcAuditLog | null> {
	try {
		const res = await fetch(`${plcUrl}/${did}/log/audit`);
		if (!res.ok) {
			return null;
		}
		const log = (await res.json()) as PlcAuditLog[];
		return log.filter((op) => !op.nullified).pop() ?? null;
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
