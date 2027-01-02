/**
 * DID document resolver with a PLC fallback.
 *
 * plc.directory rate-limits by IP, and Cloudflare Workers egress from
 * shared IPs, so a Worker's fetch to plc.directory regularly fails
 * (429/525) even though the directory is up. That broke OAuth
 * `include:` permission-set resolution for every client that uses it
 * (Colibri, Comail, Bluesky's own authFullApp): PAR failed with
 * "failed to resolve did document".
 *
 * Strategy for did:plc:
 *   1. plc.directory, with a descriptive User-Agent and one retry.
 *   2. Slingshot (microcosm) mini-doc as fallback: it returns the
 *      handle, PDS endpoint and signing key, from which a minimal
 *      DID document is constructed. The lexicon record proof is then
 *      verified against that signing key, so the fallback trusts
 *      Slingshot for key material only when plc.directory is
 *      unreachable from this isolate.
 * Results are cached in-isolate for an hour to cut directory load.
 * did:web delegates to the standard resolver.
 */

import {
	PlcDidDocumentResolver,
	WebDidDocumentResolver,
	type DidDocumentResolver,
} from "@atcute/identity-resolver";
import type { DidDocument } from "@atcute/identity";

const CACHE_TTL_MS = 60 * 60 * 1000;
const cache = new Map<string, { doc: DidDocument; expires: number }>();

/**
 * Drop the cached DID document for one DID. Callers that just saw a
 * signature fail against the cached #atproto key use this before
 * re-resolving, so a key rotation is picked up immediately instead
 * of after the hour-long TTL.
 */
export function invalidateDidDocumentCache(did: string): void {
	cache.delete(did);
}

const fetchWithUa: typeof fetch = (input, init) =>
	globalThis.fetch(input, {
		...init,
		headers: {
			...(init?.headers as Record<string, string> | undefined),
			"user-agent": "Haven PDS (atproto; +https://pds2.xyehr.cn)",
		},
	});

interface MiniDoc {
	did: string;
	handle: string;
	pds: string;
	signing_key: string;
}

export async function resolveViaSlingshot(did: string): Promise<DidDocument> {
	const url = new URL(
		"/xrpc/com.bad-example.identity.resolveMiniDoc",
		"https://slingshot.microcosm.blue",
	);
	url.searchParams.set("identifier", did);
	const res = await fetchWithUa(url, {
		headers: { accept: "application/json" },
		signal: AbortSignal.timeout(5000),
	});
	if (!res.ok) {
		throw new Error(`slingshot mini-doc failed; status=${res.status}`);
	}
	const mini = (await res.json()) as MiniDoc;
	if (mini.did !== did || !mini.pds || !mini.signing_key) {
		throw new Error(`slingshot mini-doc mismatch; did=${did}`);
	}
	return {
		"@context": [
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/multikey/v1",
		],
		id: did,
		alsoKnownAs: mini.handle ? [`at://${mini.handle}`] : [],
		verificationMethod: [
			{
				id: `${did}#atproto`,
				type: "Multikey",
				controller: did,
				publicKeyMultibase: mini.signing_key,
			},
		],
		service: [
			{
				id: "#atproto_pds",
				type: "AtprotoPersonalDataServer",
				serviceEndpoint: mini.pds,
			},
		],
	} as DidDocument;
}

export class PlcFallbackDidDocumentResolver implements DidDocumentResolver {
	private plc = new PlcDidDocumentResolver({
		apiUrl: "https://plc.directory",
		fetch: fetchWithUa,
	});
	private web = new WebDidDocumentResolver({ fetch: fetchWithUa });

	async resolve(
		did: Parameters<DidDocumentResolver["resolve"]>[0],
		options?: Parameters<DidDocumentResolver["resolve"]>[1],
	): Promise<DidDocument> {
		if (!did.startsWith("did:plc:")) {
			return this.web.resolve(did as `did:web:${string}`, options);
		}
		if (!options?.noCache) {
			const hit = cache.get(did);
			if (hit && hit.expires > Date.now()) return hit.doc;
		}
		let doc: DidDocument;
		try {
			doc = await this.plc.resolve(did as `did:plc:${string}`, options);
		} catch {
			try {
				doc = await this.plc.resolve(did as `did:plc:${string}`, options);
			} catch {
				doc = await resolveViaSlingshot(did);
			}
		}
		cache.set(did, { doc, expires: Date.now() + CACHE_TTL_MS });
		return doc;
	}
}
