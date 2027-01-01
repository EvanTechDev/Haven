import { describe, expect, it } from "vitest";
import {
	InMemoryOAuthStorage,
	generateTokens,
	isRedirectUriAllowed,
	isScopeWithinDeclared,
	refreshTokens,
	type ClientMetadata,
	type TokenData,
} from "../src/index.js";

const client = (over: Partial<ClientMetadata>): ClientMetadata => ({
	clientId: "https://client.example.com/metadata.json",
	clientName: "Test",
	redirectUris: ["https://client.example.com/callback"],
	...over,
});

describe("redirect URI matching", () => {
	it("exact match for https", () => {
		expect(
			isRedirectUriAllowed(client({}), "https://client.example.com/callback"),
		).toBe(true);
		expect(
			isRedirectUriAllowed(client({}), "https://client.example.com/other"),
		).toBe(false);
	});

	it("loopback port is ignored, host and path are not", () => {
		const loop = client({ redirectUris: ["http://127.0.0.1:8080/cb"] });
		expect(isRedirectUriAllowed(loop, "http://127.0.0.1:9999/cb")).toBe(true);
		expect(isRedirectUriAllowed(loop, "http://127.0.0.1:9999/other")).toBe(
			false,
		);
		expect(isRedirectUriAllowed(loop, "http://localhost:9999/cb")).toBe(false);
		expect(isRedirectUriAllowed(loop, "https://127.0.0.1:9999/cb")).toBe(false);
	});

	it("loopback request never matches a non-loopback registration", () => {
		expect(isRedirectUriAllowed(client({}), "http://127.0.0.1/callback")).toBe(
			false,
		);
	});
});

describe("declared scope enforcement", () => {
	it("requested scope must be within the declared set", () => {
		const declared = client({ scope: "atproto transition:generic" });
		expect(isScopeWithinDeclared(declared, "atproto")).toBe(true);
		expect(isScopeWithinDeclared(declared, "atproto transition:generic")).toBe(
			true,
		);
		expect(isScopeWithinDeclared(declared, "atproto identity:*")).toBe(false);
	});

	it("no declared scope means unrestricted", () => {
		expect(isScopeWithinDeclared(client({}), "atproto identity:*")).toBe(true);
	});
});

describe("atomic consumption", () => {
	it("auth code can be consumed once", async () => {
		const storage = new InMemoryOAuthStorage();
		await storage.saveAuthCode("code-1", {
			clientId: "c",
			redirectUri: "https://client.example.com/callback",
			codeChallenge: "x".repeat(43),
			codeChallengeMethod: "S256",
			scope: "atproto",
			sub: "did:plc:aaa",
			expiresAt: Date.now() + 60_000,
		});
		const [a, b] = await Promise.all([
			storage.consumeAuthCode("code-1"),
			storage.consumeAuthCode("code-1"),
		]);
		expect([a, b].filter(Boolean)).toHaveLength(1);
	});

	it("PAR consumption is bound to the client and single-use", async () => {
		const storage = new InMemoryOAuthStorage();
		await storage.savePAR("urn:ietf:params:oauth:request_uri:x", {
			clientId: "client-a",
			params: { client_id: "client-a" },
			expiresAt: Date.now() + 60_000,
		});
		expect(
			await storage.consumePAR(
				"urn:ietf:params:oauth:request_uri:x",
				"client-b",
			),
		).toBeNull();
		expect(
			await storage.consumePAR(
				"urn:ietf:params:oauth:request_uri:x",
				"client-a",
			),
		).not.toBeNull();
		expect(
			await storage.consumePAR(
				"urn:ietf:params:oauth:request_uri:x",
				"client-a",
			),
		).toBeNull();
	});

	it("refresh rotation is atomic and reuse revokes the family", async () => {
		const storage = new InMemoryOAuthStorage();
		const { tokenData } = generateTokens({
			sub: "did:plc:aaa",
			clientId: "c",
			scope: "atproto",
		});
		await storage.saveTokens(tokenData);
		const next = refreshTokens(tokenData, true).tokenData;
		const rotated = await storage.rotateRefreshToken(
			tokenData.refreshToken,
			next,
		);
		expect(rotated.status).toBe("ok");
		expect(next.familyId).toBe(tokenData.familyId);
		// The new pair works...
		expect(await storage.getTokenByAccess(next.accessToken)).not.toBeNull();
		// ...until the old refresh token is replayed: family revoked.
		const reuse = await storage.rotateRefreshToken(
			tokenData.refreshToken,
			refreshTokens(next, true).tokenData,
		);
		expect(reuse.status).toBe("reuse");
		expect(await storage.getTokenByAccess(next.accessToken)).toBeNull();
		expect(await storage.getTokenByRefresh(next.refreshToken)).toBeNull();
	});

	it("unknown refresh token is invalid, not reuse", async () => {
		const storage = new InMemoryOAuthStorage();
		const dummy: TokenData = generateTokens({
			sub: "",
			clientId: "c",
			scope: "atproto",
		}).tokenData;
		expect((await storage.rotateRefreshToken("nope", dummy)).status).toBe(
			"invalid",
		);
	});
});
