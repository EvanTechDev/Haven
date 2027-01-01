/**
 * Tenant token index: routing opaque tokens to their owning tenant.
 *
 * In multi-tenant mode an OAuth access/refresh token, a passkey
 * registration token or a static auth token carries no tenant identity,
 * so the Worker resolves the tenant from the token itself. The directory
 * Durable Object keeps `tenant_token_index` (SHA-256 token hash -> DID +
 * kind) for that lookup; only hashes are stored, never token values.
 *
 * The index is a routing cache, not an authorization source: token
 * validity is always decided by the owning account Durable Object after
 * routing. That is why index writes are best-effort — a failed write
 * must not fail token issuance (the authorization code is already
 * consumed by then). The lookup path does NOT scan tenant accounts on
 * an index miss by default — that turned every unknown token into an
 * unauthenticated full-tenant scan. A time-boxed legacy scan can be
 * enabled with TOKEN_SCAN_UNTIL (epoch ms) while pre-index tokens age
 * out; after the deadline an index miss is a plain rejection.
 */
import type {
	ClientMetadata,
	OAuthStorage,
	PARData,
	TokenData,
} from "@getcirrus/oauth-provider";
import type { PDSEnv } from "./types";
import type {
	TenantDirectoryDurableObject,
	TenantTokenIndexEntry,
	TenantTokenKind,
} from "./tenant-directory";

export type { TenantTokenKind };

/** SHA-256 of a token value, base64-encoded, as stored in the index. */
export async function tokenDigest(value: string): Promise<string> {
	const bytes = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(value),
	);
	return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

/**
 * The directory operations the index needs. A
 * `DurableObjectStub<TenantDirectoryDurableObject>` satisfies this
 * structurally; tests can substitute a fake.
 */
export interface TokenIndexDirectory {
	oauthSaveClient?(clientId: string, metadata: ClientMetadata): Promise<void>;
	oauthGetClient?(clientId: string): Promise<ClientMetadata | null>;
	oauthSavePAR?(requestUri: string, data: PARData): Promise<void>;
	oauthGetPAR?(requestUri: string): Promise<PARData | null>;
	oauthDeletePAR?(requestUri: string): Promise<void>;
	oauthConsumePAR?(
		requestUri: string,
		clientId: string,
	): Promise<PARData | null>;
	oauthCheckAndSaveNonce?(nonce: string): Promise<boolean>;
	putTokenIndexes(entries: TenantTokenIndexEntry[]): Promise<void>;
	deleteTokenIndexes(tokenHashes: string[]): Promise<void>;
	lookupTokenIndex(
		tokenHash: string,
	): Promise<{ did: string; kind: string } | null>;
	putTokenIndex(
		tokenHash: string,
		did: string,
		kind: TenantTokenKind,
	): Promise<void>;
	listAccounts(): Promise<Array<{ did: string; handle: string }>>;
}

function directoryFor(
	env: PDSEnv,
): DurableObjectStub<TenantDirectoryDurableObject> | null {
	if (env.MULTI_TENANT !== "true" || !env.TENANTS || !env.DID) return null;
	return env.TENANTS.get(env.TENANTS.idFromName("directory"));
}

/**
 * Index a freshly issued OAuth token pair under the tenant whose account
 * Durable Object stores it (`did`, the resolved tenant — the same DID
 * the scan fallback would backfill). Best-effort: failures are logged
 * and swallowed so issuance still succeeds and first use backfills.
 */
export async function indexOAuthTokens(
	directory: TokenIndexDirectory,
	did: string,
	data: TokenData,
): Promise<void> {
	if (data.sub !== did) {
		// The token lives in `did`'s account DO, so routing must send it
		// there regardless of the subject claim; validity (including any
		// subject check) is decided by that account. Log the mismatch —
		// it means issuance ran under a different tenant than it minted
		// for, which should not happen.
		console.error(
			`OAuth token subject ${data.sub} does not match tenant ${did}; indexing under the storing tenant`,
		);
	}
	try {
		const [accessHash, refreshHash] = await Promise.all([
			tokenDigest(data.accessToken),
			tokenDigest(data.refreshToken),
		]);
		await directory.putTokenIndexes([
			{ tokenHash: accessHash, did, kind: "oauth-access" },
			{ tokenHash: refreshHash, did, kind: "oauth-refresh" },
		]);
	} catch (error) {
		console.error(
			"Failed to index issued OAuth tokens; first use will scan and backfill:",
			error,
		);
	}
}

/**
 * Remove index entries for revoked tokens. Best-effort like indexing:
 * a leftover entry only routes the (now invalid) token to its tenant,
 * where verification rejects it.
 */
export async function unindexOAuthTokens(
	env: PDSEnv,
	tokens: Array<string | undefined>,
): Promise<void> {
	const directory = directoryFor(env);
	if (!directory) return;
	await unindexTokens(directory, tokens);
}

async function unindexTokens(
	directory: TokenIndexDirectory,
	tokens: Array<string | undefined>,
): Promise<void> {
	const values = [...new Set(tokens.filter((t): t is string => !!t))];
	if (values.length === 0) return;
	try {
		const hashes = await Promise.all(values.map(tokenDigest));
		await directory.deleteTokenIndexes(hashes);
	} catch (error) {
		console.error("Failed to remove revoked OAuth tokens from index:", error);
	}
}

/**
 * Wrap an account's OAuth storage so token issuance writes the tenant
 * token index immediately, instead of waiting for first use to scan and
 * backfill. Both issuance paths (authorization-code exchange and
 * refresh-token rotation) funnel through `saveTokens`, so wrapping the
 * storage covers both without touching the OAuth provider package.
 *
 * Revocation removes the access token's entry, plus the refresh
 * token's when the pair can still be read before revoking. A rotated
 * refresh token whose access token had already expired keeps its entry
 * until the account is deleted; it still routes to the right tenant and
 * is rejected there as revoked, so this is staleness, not a bypass.
 */
export function withTenantTokenIndex(
	storage: OAuthStorage,
	options: { did: string; directory: TokenIndexDirectory },
): OAuthStorage {
	const { did, directory } = options;
	const wrapped: OAuthStorage = {
		async saveAuthCode(code, data) {
			await storage.saveAuthCode(code, data);
			try {
				await directory.putTokenIndex(
					await tokenDigest(code),
					did,
					"oauth-code",
				);
			} catch (error) {
				console.error("Failed to index auth code:", error);
			}
		},
		getAuthCode: (code) => storage.getAuthCode(code),
		deleteAuthCode: (code) => storage.deleteAuthCode(code),
		async consumeAuthCode(code) {
			const data = await storage.consumeAuthCode(code);
			await unindexTokens(directory, [code]);
			return data;
		},
		async rotateRefreshToken(refreshToken, next) {
			const result = await storage.rotateRefreshToken(refreshToken, next);
			if (result.status === "ok") {
				await indexOAuthTokens(directory, did, next);
				await unindexTokens(directory, [result.previous.accessToken]);
			}
			return result;
		},
		async saveTokens(data) {
			await storage.saveTokens(data);
			await indexOAuthTokens(directory, did, data);
		},
		getTokenByAccess: (accessToken) => storage.getTokenByAccess(accessToken),
		getTokenByRefresh: (refreshToken) =>
			storage.getTokenByRefresh(refreshToken),
		async revokeToken(accessToken) {
			const existing = await storage
				.getTokenByAccess(accessToken)
				.catch(() => null);
			await storage.revokeToken(accessToken);
			await unindexTokens(directory, [accessToken, existing?.refreshToken]);
		},
		// Pre-auth state lives in the directory DO (shared), not the
		// tenant account: PAR/client resolution happens before login.
		saveClient: (clientId, metadata) =>
			directory.oauthSaveClient
				? directory.oauthSaveClient(clientId, metadata)
				: storage.saveClient(clientId, metadata),
		getClient: (clientId) =>
			directory.oauthGetClient
				? (directory.oauthGetClient(clientId) as ReturnType<
						OAuthStorage["getClient"]
					>)
				: storage.getClient(clientId),
		savePAR: (requestUri, data) =>
			directory.oauthSavePAR
				? directory.oauthSavePAR(requestUri, data)
				: storage.savePAR(requestUri, data),
		getPAR: (requestUri) =>
			directory.oauthGetPAR
				? (directory.oauthGetPAR(requestUri) as ReturnType<
						OAuthStorage["getPAR"]
					>)
				: storage.getPAR(requestUri),
		deletePAR: (requestUri) =>
			directory.oauthDeletePAR
				? directory.oauthDeletePAR(requestUri)
				: storage.deletePAR(requestUri),
		consumePAR: (requestUri, clientId) =>
			directory.oauthConsumePAR
				? (directory.oauthConsumePAR(requestUri, clientId) as ReturnType<
						OAuthStorage["consumePAR"]
					>)
				: storage.consumePAR(requestUri, clientId),
		checkAndSaveNonce: (nonce) =>
			directory.oauthCheckAndSaveNonce
				? directory.oauthCheckAndSaveNonce(nonce)
				: storage.checkAndSaveNonce(nonce),
	};
	if (storage.revokeAllTokens) {
		// Index entries for the revoked pairs are left behind: the
		// storage interface cannot enumerate a subject's token hashes.
		// They route to the right tenant and are rejected there.
		wrapped.revokeAllTokens = (sub) => storage.revokeAllTokens!(sub);
	}
	return wrapped;
}

/**
 * The OAuth storage for a request's resolved tenant: indexed in
 * multi-tenant mode, the account storage untouched otherwise (legacy
 * single-account deployments have no directory and no routing to do).
 * A multi-tenant request with no resolved tenant DID or no TENANTS
 * binding also gets the raw storage — tenant resolution already fails
 * closed for authenticated requests in that state, and indexing under
 * a guessed DID would route tokens to an account that does not hold
 * them.
 */
export function oauthStorageForTenant(
	env: PDSEnv,
	storage: OAuthStorage,
): OAuthStorage {
	if (env.MULTI_TENANT === "true" && env.TENANTS && !env.DID) {
		// No tenant resolved yet (pre-login PAR/authorize): only the
		// shared directory state is reachable. Tenant-bound operations
		// fail closed with a clear error instead of touching an
		// unconfigured account DO.
		const directory = env.TENANTS.get(
			env.TENANTS.idFromName("directory"),
		) as unknown as TokenIndexDirectory;
		const noTenant = async (): Promise<never> => {
			throw new Error("No tenant account resolved for this OAuth request");
		};
		return {
			saveAuthCode: noTenant,
			getAuthCode: async () => null,
			deleteAuthCode: async () => {},
			consumeAuthCode: async () => null,
			rotateRefreshToken: async () => ({ status: "invalid" as const }),
			saveTokens: noTenant,
			getTokenByAccess: async () => null,
			getTokenByRefresh: async () => null,
			revokeToken: async () => {},
			saveClient: (clientId, metadata) =>
				directory.oauthSaveClient!(clientId, metadata),
			getClient: (clientId) =>
				directory.oauthGetClient!(clientId) as ReturnType<
					OAuthStorage["getClient"]
				>,
			savePAR: (requestUri, data) => directory.oauthSavePAR!(requestUri, data),
			getPAR: (requestUri) =>
				directory.oauthGetPAR!(requestUri) as ReturnType<
					OAuthStorage["getPAR"]
				>,
			deletePAR: (requestUri) => directory.oauthDeletePAR!(requestUri),
			consumePAR: (requestUri, clientId) =>
				directory.oauthConsumePAR!(requestUri, clientId) as ReturnType<
					OAuthStorage["consumePAR"]
				>,
			checkAndSaveNonce: (nonce) => directory.oauthCheckAndSaveNonce!(nonce),
		};
	}
	const directory = directoryFor(env);
	if (!directory) return storage;
	return withTenantTokenIndex(storage, { did: env.DID, directory });
}

/**
 * Resolve the tenant DID owning an opaque token. Index only, unless
 * `allowLegacyScan` is set (TOKEN_SCAN_UNTIL window): then a miss
 * scans tenant accounts via `scanAccount` and backfills on a hit.
 * Unknown tokens must never trigger a scan by default.
 */
export async function tenantDidForToken(
	deps: {
		directory: TokenIndexDirectory;
		scanAccount: (
			did: string,
			token: string,
			kind: TenantTokenKind,
		) => Promise<boolean>;
		allowLegacyScan?: boolean;
	},
	token: string,
	kind: TenantTokenKind,
): Promise<string | null> {
	const hash = await tokenDigest(token);
	const indexed = await deps.directory.lookupTokenIndex(hash);
	if (indexed) return indexed.did;
	if (!deps.allowLegacyScan) return null;
	for (const account of await deps.directory.listAccounts()) {
		if (await deps.scanAccount(account.did, token, kind)) {
			await deps.directory.putTokenIndex(hash, account.did, kind);
			return account.did;
		}
	}
	return null;
}
