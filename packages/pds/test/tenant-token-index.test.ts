import { describe, expect, it, vi } from "vitest";
import {
	InMemoryOAuthStorage,
	type TokenData,
} from "@getcirrus/oauth-provider";
import { env, runInDurableObject } from "./helpers";
import { TenantDirectoryDurableObject } from "../src/tenant-directory";
import { getProvider } from "../src/oauth";
import {
	oauthStorageForTenant,
	tenantDidForToken,
	tokenDigest,
	withTenantTokenIndex,
	type TokenIndexDirectory,
} from "../src/tenant-token-index";

function tokenPair(did: string, label: string): TokenData {
	const now = Date.now();
	return {
		accessToken: `access-${label}-${crypto.randomUUID()}`,
		refreshToken: `refresh-${label}-${crypto.randomUUID()}`,
		clientId: "https://example.com/client-metadata.json",
		sub: did,
		scope: "atproto",
		issuedAt: now,
		accessExpiresAt: now + 60 * 60 * 1000,
		refreshExpiresAt: now + 24 * 60 * 60 * 1000,
	};
}

async function lookup(directory: TokenIndexDirectory, token: string) {
	return directory.lookupTokenIndex(await tokenDigest(token));
}

describe("OAuth issuance writes the tenant token index", () => {
	it("indexes both tokens at saveTokens time, before any use", async () => {
		const did = `did:plc:index${crypto.randomUUID().replaceAll("-", "")}`;
		const directory = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		const account = env.ACCOUNT.get(env.ACCOUNT.idFromName(did));
		const storage = withTenantTokenIndex(await account.authStore(), {
			did,
			directory,
		});
		const pair = tokenPair(did, "issued");

		expect(await lookup(directory, pair.accessToken)).toBeNull();
		await storage.saveTokens(pair);

		// No token lookup / scan has happened yet: issuance alone must
		// have populated the index for both halves of the pair.
		expect(await lookup(directory, pair.accessToken)).toEqual({
			did,
			kind: "oauth-access",
		});
		expect(await lookup(directory, pair.refreshToken)).toEqual({
			did,
			kind: "oauth-refresh",
		});
		expect((await storage.getTokenByAccess(pair.accessToken))?.sub).toBe(did);
	});

	it("indexes the pair issued by a real refresh-token grant", async () => {
		const did = `did:plc:grant${crypto.randomUUID().replaceAll("-", "")}`;
		const directory = env.TENANTS!.get(env.TENANTS!.idFromName("directory"));
		const account = env.ACCOUNT.get(env.ACCOUNT.idFromName(did));
		// Seed a pre-index pair directly in the account store, as a
		// token issued before issuance-time indexing would exist.
		const seed = tokenPair(did, "seed");
		await (await account.authStore()).saveTokens(seed);
		expect(await lookup(directory, seed.refreshToken)).toBeNull();

		try {
			const provider = getProvider({
				...env,
				MULTI_TENANT: "true",
				DID: did,
			});
			const response = await provider.handleToken(
				new Request("https://pds.test/oauth/token", {
					method: "POST",
					headers: {
						"Content-Type": "application/x-www-form-urlencoded",
					},
					body: new URLSearchParams({
						grant_type: "refresh_token",
						refresh_token: seed.refreshToken,
					}),
				}),
			);
			expect(response.status).toBe(200);
			const issued = (await response.json()) as {
				access_token: string;
				refresh_token: string;
			};
			expect(issued.access_token).not.toBe(seed.accessToken);
			expect(issued.refresh_token).not.toBe(seed.refreshToken);

			// The rotated pair is indexed immediately, without the new
			// tokens ever being presented for tenant resolution.
			expect(await lookup(directory, issued.access_token)).toEqual({
				did,
				kind: "oauth-access",
			});
			expect(await lookup(directory, issued.refresh_token)).toEqual({
				did,
				kind: "oauth-refresh",
			});
		} finally {
			await directory.deleteAccount(did);
		}
	});

	it("removes the revoked pair from the index on rotation", async () => {
		const did = `did:plc:rotate${crypto.randomUUID().replaceAll("-", "")}`;
		const directory = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		const storage = withTenantTokenIndex(new InMemoryOAuthStorage(), {
			did,
			directory,
		});
		const first = tokenPair(did, "first");
		const second = tokenPair(did, "second");

		await storage.saveTokens(first);
		// Provider rotation order: revoke the old pair, save the new one.
		await storage.revokeToken(first.accessToken);
		await storage.saveTokens(second);

		expect(await lookup(directory, first.accessToken)).toBeNull();
		expect(await lookup(directory, first.refreshToken)).toBeNull();
		expect(await lookup(directory, second.accessToken)).toEqual({
			did,
			kind: "oauth-access",
		});
		expect(await lookup(directory, second.refreshToken)).toEqual({
			did,
			kind: "oauth-refresh",
		});
	});

	it("still issues tokens when the index write fails", async () => {
		const did = "did:plc:indexfailure";
		const inner = new InMemoryOAuthStorage();
		const directory: TokenIndexDirectory = {
			putTokenIndexes: vi.fn(async () => {
				throw new Error("directory unavailable");
			}),
			deleteTokenIndexes: vi.fn(async () => {}),
			lookupTokenIndex: vi.fn(async () => null),
			putTokenIndex: vi.fn(async () => {}),
			listAccounts: vi.fn(async () => []),
		};
		const storage = withTenantTokenIndex(inner, { did, directory });
		const pair = tokenPair(did, "unindexed");
		const error = vi.spyOn(console, "error").mockImplementation(() => {});

		try {
			// The index is a routing cache with a scan-and-backfill
			// fallback, so its failure must not burn the grant.
			await expect(storage.saveTokens(pair)).resolves.toBeUndefined();
			expect((await storage.getTokenByAccess(pair.accessToken))?.sub).toBe(did);
			expect(error).toHaveBeenCalled();
		} finally {
			error.mockRestore();
		}
	});

	it("leaves single-account storage unwrapped", async () => {
		const inner = new InMemoryOAuthStorage();
		expect(oauthStorageForTenant(env, inner)).toBe(inner);
		// Multi-tenant with no resolved tenant gets the shared
		// pre-auth storage, never the raw account storage.
		expect(
			oauthStorageForTenant({ ...env, MULTI_TENANT: "true", DID: "" }, inner),
		).not.toBe(inner);
	});
});

describe("tenant resolution from an opaque token", () => {
	function fakeDirectory(
		indexed: { did: string; kind: string } | null,
		accounts: Array<{ did: string; handle: string }>,
	) {
		return {
			putTokenIndexes: vi.fn(async () => {}),
			deleteTokenIndexes: vi.fn(async () => {}),
			lookupTokenIndex: vi.fn(async () => indexed),
			putTokenIndex: vi.fn(async () => {}),
			listAccounts: vi.fn(async () => accounts),
		} satisfies TokenIndexDirectory;
	}

	it("resolves from the index without scanning accounts", async () => {
		const directory = fakeDirectory(
			{ did: "did:plc:owner", kind: "oauth-access" },
			[{ did: "did:plc:owner", handle: "owner.example.com" }],
		);
		const scanAccount = vi.fn(async () => true);

		await expect(
			tenantDidForToken({ directory, scanAccount }, "token", "oauth-access"),
		).resolves.toBe("did:plc:owner");
		expect(directory.listAccounts).not.toHaveBeenCalled();
		expect(scanAccount).not.toHaveBeenCalled();
	});

	it("scans and backfills on an index miss (pre-index tokens)", async () => {
		const directory = fakeDirectory(null, [
			{ did: "did:plc:other", handle: "other.example.com" },
			{ did: "did:plc:owner", handle: "owner.example.com" },
		]);
		const scanAccount = vi.fn(async (did: string) => did === "did:plc:owner");

		await expect(
			tenantDidForToken(
				{ directory, scanAccount, allowLegacyScan: true },
				"token",
				"oauth-refresh",
			),
		).resolves.toBe("did:plc:owner");
		expect(scanAccount).toHaveBeenCalledTimes(2);
		expect(directory.putTokenIndex).toHaveBeenCalledWith(
			await tokenDigest("token"),
			"did:plc:owner",
			"oauth-refresh",
		);
	});

	it("returns null and backfills nothing when no tenant owns the token", async () => {
		const directory = fakeDirectory(null, [
			{ did: "did:plc:other", handle: "other.example.com" },
		]);

		await expect(
			tenantDidForToken(
				{ directory, scanAccount: async () => false },
				"token",
				"auth-token",
			),
		).resolves.toBeNull();
		expect(directory.putTokenIndex).not.toHaveBeenCalled();
	});
});

describe("directory token index batches", () => {
	it("writes a pair atomically: a bad entry rolls the batch back", async () => {
		const stub = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		await runInDurableObject(
			stub,
			async (instance: TenantDirectoryDurableObject) => {
				const goodHash = await tokenDigest("good-token");
				await expect(
					instance.putTokenIndexes([
						{ tokenHash: goodHash, did: "did:plc:aaa", kind: "oauth-access" },
						{
							tokenHash: await tokenDigest("bad-token"),
							// NOT NULL violation inside the same transaction.
							did: null as unknown as string,
							kind: "oauth-refresh",
						},
					]),
				).rejects.toThrow();
				expect(await instance.lookupTokenIndex(goodHash)).toBeNull();
			},
		);
	});
});

describe("pre-auth OAuth state without a resolved tenant", () => {
	it("stores client metadata and PAR in the directory, not an account DO", async () => {
		const clientId = `https://example.com/${crypto.randomUUID()}.json`;
		const requestUri = `urn:ietf:params:oauth:request_uri:${crypto.randomUUID()}`;
		const noTenantEnv = {
			...env,
			MULTI_TENANT: "true",
			DID: undefined,
		} as typeof env;
		// Raw storage that explodes if touched: pre-auth operations must
		// never reach an (unconfigured) account DO.
		const exploding = new Proxy(new InMemoryOAuthStorage(), {
			get: () => () => {
				throw new Error("Account Durable Object must be configured before use");
			},
		});
		const storage = oauthStorageForTenant(noTenantEnv, exploding);

		await storage.saveClient(clientId, {
			clientId,
			clientName: "Test",
			redirectUris: ["https://example.com/callback"],
		});
		expect((await storage.getClient(clientId))?.clientName).toBe("Test");

		await storage.savePAR(requestUri, {
			clientId,
			params: { login_hint: "test.example.com" },
			expiresAt: Date.now() + 60_000,
		});
		expect((await storage.getPAR(requestUri))?.params.login_hint).toBe(
			"test.example.com",
		);
		await storage.deletePAR(requestUri);
		expect(await storage.getPAR(requestUri)).toBeNull();

		expect(await storage.checkAndSaveNonce(crypto.randomUUID())).toBe(true);

		// Tenant-bound operations fail closed / empty, never explode.
		expect(await storage.getTokenByAccess("x")).toBeNull();
		expect(await storage.getAuthCode("x")).toBeNull();
		await expect(
			storage.saveTokens(tokenPair("did:plc:aaa", "no-tenant")),
		).rejects.toThrow("No tenant account resolved");
	});

	it("indexes auth codes under the issuing tenant for token routing", async () => {
		const did = `did:plc:code${crypto.randomUUID().replaceAll("-", "")}`;
		const directory = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		const account = env.ACCOUNT.get(env.ACCOUNT.idFromName(did));
		const storage = withTenantTokenIndex(await account.authStore(), {
			did,
			directory,
		});
		const code = crypto.randomUUID();
		await storage.saveAuthCode(code, {
			clientId: "https://example.com/client.json",
			redirectUri: "https://example.com/callback",
			scope: "atproto",
			codeChallenge: "x".repeat(43),
			codeChallengeMethod: "S256",
			sub: did,
			expiresAt: Date.now() + 60_000,
		} as never);
		expect(await lookup(directory, code)).toMatchObject({
			did,
			kind: "oauth-code",
		});
	});
});
