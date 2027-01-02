/**
 * Client resolver for DID-based client discovery
 * Resolves OAuth client metadata from DIDs for AT Protocol
 */

import { ensureValidDid } from "@atproto/syntax";
import {
	oauthClientMetadataSchema,
	type OAuthClientMetadata,
} from "@atproto/oauth-types";
import type { ClientMetadata, OAuthStorage, JWK } from "./storage.js";
import { fetchRemoteJwks } from "./client-auth.js";

export type { OAuthClientMetadata };

const MAX_METADATA_BYTES = 64 * 1024;
const MAX_STALE_MS = 24 * 60 * 60 * 1000;
const FETCH_DEADLINE_MS = 10_000;

async function readLimitedText(res: Response, maxBytes: number): Promise<string> {
	const reader = res.body?.getReader();
	if (!reader) {
		if (typeof res.json === "function") {
			return JSON.stringify(await res.json());
		}
		return "";
	}
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > maxBytes) {
			await reader.cancel().catch(() => {});
			throw new Error("response too large");
		}
		chunks.push(value);
	}
	const out = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		out.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return new TextDecoder().decode(out);
}

/**
 * Client resolution error
 */
export class ClientResolutionError extends Error {
	constructor(
		message: string,
		public readonly code: string,
	) {
		super(message);
		this.name = "ClientResolutionError";
	}
}

/**
 * Options for client resolution
 */
export interface ClientResolverOptions {
	/** Storage for caching client metadata */
	storage?: OAuthStorage;
	/** Cache TTL in milliseconds (default: 1 hour) */
	cacheTtl?: number;
	/** Fetch function for making HTTP requests (for testing) */
	fetch?: typeof globalThis.fetch;
}

/**
 * Check if a string is a valid HTTPS URL
 */
function isHttpsUrl(value: string): boolean {
	try {
		const url = new URL(value);
		return url.protocol === "https:";
	} catch {
		return false;
	}
}

/**
 * Check if a client ID is a valid localhost client per AT Protocol spec.
 * Localhost clients use http://localhost with no port, and encode
 * redirect_uri and scope as query parameters.
 * @see https://atproto.com/specs/oauth#clients
 */
function isLocalhostClient(value: string): boolean {
	try {
		const url = new URL(value);
		// Must be http://localhost with no port
		return (
			url.protocol === "http:" && url.hostname === "localhost" && !url.port
		);
	} catch {
		return false;
	}
}

/**
 * Parse localhost client metadata from the client_id URL.
 * Per AT Protocol spec, redirect_uri and scope are encoded as query params.
 * Defaults to http://127.0.0.1/ and http://[::1]/ for redirect URIs.
 */
function isLoopbackRedirectUri(value: string): boolean {
	try {
		const url = new URL(value);
		if (url.protocol !== "http:") return false;
		if (url.username || url.password) return false;
		return (
			url.hostname === "127.0.0.1" ||
			url.hostname === "[::1]" ||
			url.hostname === "localhost"
		);
	} catch {
		return false;
	}
}

function parseLocalhostClientMetadata(clientId: string): ClientMetadata {
	const url = new URL(clientId);
	if (url.pathname !== "/" || url.username || url.password) {
		throw new ClientResolutionError(
			"Invalid localhost client ID",
			"invalid_client",
		);
	}

	// Get redirect_uri from query params, default to loopback addresses
	const redirectUriParam = url.searchParams.get("redirect_uri");
	const redirectUris = redirectUriParam
		? [redirectUriParam]
		: ["http://127.0.0.1/", "http://[::1]/"];
	if (!redirectUris.every(isLoopbackRedirectUri)) {
		throw new ClientResolutionError(
			"Localhost client redirect_uri must be an http loopback address",
			"invalid_client",
		);
	}

	// Scope is informational for localhost clients
	const scope = url.searchParams.get("scope") ?? "atproto";

	return {
		clientId,
		clientName: "Localhost Client",
		redirectUris,
		tokenEndpointAuthMethod: "none", // Localhost clients are always public
		scope,
		cachedAt: Date.now(),
	};
}

/**
 * Validate that a string is a valid DID using @atproto/syntax
 */
function isValidDid(value: string): boolean {
	try {
		ensureValidDid(value);
		return true;
	} catch {
		return false;
	}
}

/**
 * Get the client metadata URL from a client ID
 * Supports both URL-based and DID-based client IDs
 */
function getClientMetadataUrl(clientId: string): string | null {
	// URL-based client ID: the URL itself is the metadata endpoint
	if (isHttpsUrl(clientId)) {
		return clientId;
	}

	// DID-based client ID: derive the metadata URL
	if (clientId.startsWith("did:web:")) {
		// did:web:example.com -> https://example.com/.well-known/oauth-client-metadata
		// did:web:example.com:path -> https://example.com/path/.well-known/oauth-client-metadata
		const parts = clientId.slice(8).split(":");
		const host = parts[0]!.replace(/%3A/g, ":");
		const path = parts.slice(1).join("/");
		const baseUrl = `https://${host}${path ? "/" + path : ""}`;
		return `${baseUrl}/.well-known/oauth-client-metadata`;
	}

	// Unsupported client ID format
	return null;
}

/**
 * Resolve client metadata from a DID
 */
export class ClientResolver {
	private storage?: OAuthStorage;
	private cacheTtl: number;
	private fetchFn: typeof globalThis.fetch;

	constructor(options: ClientResolverOptions = {}) {
		this.storage = options.storage;
		this.cacheTtl = options.cacheTtl ?? 60 * 60 * 1000; // 1 hour default
		this.fetchFn = options.fetch ?? globalThis.fetch.bind(globalThis);
	}

	/**
	 * Resolve client metadata from a client ID (URL or DID)
	 * @param clientId The client ID (HTTPS URL, DID, or localhost URL)
	 * @returns The client metadata
	 * @throws ClientResolutionError if resolution fails
	 */
	async resolveClient(clientId: string): Promise<ClientMetadata> {
		// Handle localhost clients per AT Protocol spec
		// These don't need network resolution - metadata is in the URL
		if (isLocalhostClient(clientId)) {
			return parseLocalhostClientMetadata(clientId);
		}

		if (!isHttpsUrl(clientId) && !isValidDid(clientId)) {
			throw new ClientResolutionError(
				`Invalid client ID format: ${clientId}`,
				"invalid_client",
			);
		}

		let staleCached: ClientMetadata | null = null;
		if (this.storage) {
			const cached = await this.storage.getClient(clientId);
			staleCached = cached;
			// Check cache validity: must have timestamp, not expired, and have auth method set
			// (entries without tokenEndpointAuthMethod are from before we added that field)
			if (
				cached &&
				cached.cachedAt &&
				Date.now() - cached.cachedAt < this.cacheTtl &&
				cached.tokenEndpointAuthMethod !== undefined
			) {
				// Backfill persisted JWKS for clients cached before
				// prefetching existed (or whose prefetch failed), so
				// assertion verification stops depending on a live
				// fetch to the client's host.
				if (!cached.jwks?.keys?.length && cached.jwksUri) {
					try {
						const remote = await fetchRemoteJwks(cached.jwksUri, this.fetchFn);
						cached.jwks = remote as unknown as { keys: JWK[] };
						await this.storage.saveClient(clientId, cached);
					} catch {
						// Verification retries the fetch at use time.
					}
				}
				return cached;
			}
		}

		const metadataUrl = getClientMetadataUrl(clientId);
		if (!metadataUrl) {
			throw new ClientResolutionError(
				`Unsupported client ID format: ${clientId}`,
				"invalid_client",
			);
		}

		// Workers egress from shared IPs and some client hosts
		// intermittently refuse those fetches; retry transient
		// failures with a descriptive User-Agent, and fall back to
		// the stale cached metadata rather than failing the login.
		let response: Response | undefined;
		let fetchError: unknown;
		const deadline = Date.now() + FETCH_DEADLINE_MS;
		for (let attempt = 0; attempt < 3 && !response; attempt++) {
			if (Date.now() >= deadline) break;
			if (attempt > 0) {
				await new Promise((r) => setTimeout(r, attempt * 400));
			}
			try {
				const remaining = deadline - Date.now();
				if (remaining <= 0) break;
				const res = await this.fetchFn(metadataUrl, {
					headers: {
						Accept: "application/json",
						"User-Agent":
							"Haven PDS (atproto OAuth client; +https://pds2.xyehr.cn)",
					},
					redirect: "manual",
					signal: AbortSignal.timeout(Math.min(5000, remaining)),
				});
				if (res.ok || (res.status !== 429 && res.status < 500)) {
					response = res;
				} else {
					fetchError = new Error(`status ${res.status}`);
				}
			} catch (e) {
				fetchError = e;
			}
		}
		const staleAllowed =
			staleCached?.tokenEndpointAuthMethod !== undefined &&
			typeof staleCached.cachedAt === "number" &&
			Date.now() - staleCached.cachedAt <= MAX_STALE_MS;
		if (!response) {
			if (staleAllowed && staleCached) {
				return staleCached;
			}
			throw new ClientResolutionError(
				`Failed to fetch client metadata: ${fetchError}`,
				"invalid_client",
			);
		}

		if (!response.ok) {
			if (staleAllowed && staleCached) {
				return staleCached;
			}
			throw new ClientResolutionError(
				`Client metadata fetch failed with status ${response.status}`,
				"invalid_client",
			);
		}

		let doc: OAuthClientMetadata;
		try {
			const text = await readLimitedText(response, MAX_METADATA_BYTES);
			const json = JSON.parse(text);
			doc = oauthClientMetadataSchema.parse(json);
		} catch (e) {
			throw new ClientResolutionError(
				`Invalid client metadata: ${e instanceof Error ? e.message : "validation failed"}`,
				"invalid_client",
			);
		}

		if (doc.client_id !== clientId) {
			throw new ClientResolutionError(
				`Client ID mismatch: expected ${clientId}, got ${doc.client_id}`,
				"invalid_client",
			);
		}

		const metadata: ClientMetadata = {
			clientId: doc.client_id,
			clientName: doc.client_name ?? clientId,
			redirectUris: doc.redirect_uris,
			logoUri: doc.logo_uri,
			clientUri: doc.client_uri,
			tokenEndpointAuthMethod:
				doc.token_endpoint_auth_method === "private_key_jwt"
					? "private_key_jwt"
					: "none",
			jwks: doc.jwks as { keys: JWK[] } | undefined,
			jwksUri: doc.jwks_uri,
			scope: doc.scope,
			cachedAt: Date.now(),
		};

		// Prefetch remote JWKS and persist the keys inline: the
		// stored copy (Durable Object) survives isolate restarts, so
		// assertion verification does not depend on a live fetch to
		// the client's host on every login. Best-effort — on failure
		// keep any previously stored keys for the same jwks_uri, and
		// verification still retries the fetch at use time.
		if (!metadata.jwks?.keys?.length && metadata.jwksUri) {
			try {
				const remote = await fetchRemoteJwks(metadata.jwksUri, this.fetchFn);
				metadata.jwks = remote as unknown as { keys: JWK[] };
			} catch {
				if (
					staleCached?.jwks?.keys?.length &&
					staleCached.jwksUri === metadata.jwksUri
				) {
					metadata.jwks = staleCached.jwks;
				}
			}
		}

		if (this.storage) {
			await this.storage.saveClient(clientId, metadata);
		}

		return metadata;
	}

	/**
	 * Validate that a redirect URI is allowed for a client
	 * @param clientId The client ID (URL or DID)
	 * @param redirectUri The redirect URI to validate
	 * @returns true if the redirect URI is allowed
	 */
	async validateRedirectUri(
		clientId: string,
		redirectUri: string,
	): Promise<boolean> {
		try {
			const metadata = await this.resolveClient(clientId);

			// For localhost clients, use relaxed matching per AT Protocol spec:
			// Port numbers are not matched, only scheme, host, and path
			if (isLocalhostClient(clientId)) {
				return this.matchesLocalhostRedirectUri(
					metadata.redirectUris,
					redirectUri,
				);
			}

			return metadata.redirectUris.includes(redirectUri);
		} catch {
			return false;
		}
	}

	/**
	 * Check if a redirect URI matches any allowed URI for localhost clients.
	 * Per AT Protocol spec, port numbers are not matched for localhost.
	 */
	private matchesLocalhostRedirectUri(
		allowedUris: string[],
		redirectUri: string,
	): boolean {
		try {
			if (!isLoopbackRedirectUri(redirectUri)) return false;
			const redirect = new URL(redirectUri);

			for (const allowed of allowedUris) {
				if (!isLoopbackRedirectUri(allowed)) continue;
				const allowedUrl = new URL(allowed);
				// Match scheme, hostname, and path - ignore port
				if (
					redirect.protocol === allowedUrl.protocol &&
					redirect.hostname === allowedUrl.hostname &&
					redirect.pathname === allowedUrl.pathname
				) {
					return true;
				}
			}
			return false;
		} catch {
			return false;
		}
	}
}

/**
 * Create a client resolver with optional caching
 */
export function createClientResolver(
	options: ClientResolverOptions = {},
): ClientResolver {
	return new ClientResolver(options);
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "[::1]", "::1", "localhost"]);

/**
 * Redirect URI matching: exact match, except loopback http URIs where
 * the port is ignored (RFC 8252 §7.3 / atproto localhost clients) —
 * scheme, loopback host and path must still match exactly. A
 * non-loopback registered URI never matches by this relaxation, and a
 * loopback request never matches a non-loopback registration.
 */
export function isRedirectUriAllowed(
	client: ClientMetadata,
	redirectUri: string,
): boolean {
	if (client.redirectUris.includes(redirectUri)) return true;
	let redirect: URL;
	try {
		redirect = new URL(redirectUri);
	} catch {
		return false;
	}
	if (redirect.protocol !== "http:" || !LOOPBACK_HOSTS.has(redirect.hostname)) {
		return false;
	}
	for (const allowed of client.redirectUris) {
		try {
			const allowedUrl = new URL(allowed);
			if (
				allowedUrl.protocol === "http:" &&
				LOOPBACK_HOSTS.has(allowedUrl.hostname) &&
				allowedUrl.hostname === redirect.hostname &&
				allowedUrl.pathname === redirect.pathname
			) {
				return true;
			}
		} catch {
			continue;
		}
	}
	return false;
}

/**
 * Enforce the scope a client declared in its metadata: every
 * requested scope token must appear in the declared set. Clients that
 * declare no scope are unrestricted (metadata scope is optional in
 * atproto; the consent screen remains the control).
 */
export function isScopeWithinDeclared(
	client: ClientMetadata,
	requestedScope: string,
): boolean {
	if (!client.scope) return true;
	const declared = new Set(client.scope.split(" ").filter(Boolean));
	return requestedScope
		.split(" ")
		.filter(Boolean)
		.every((token) => declared.has(token));
}
