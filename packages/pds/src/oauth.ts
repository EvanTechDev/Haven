/**
 * OAuth 2.1 integration for the PDS
 *
 * Connects the @getcirrus/oauth-provider package with the PDS
 * by providing storage through Durable Objects and user authentication
 * through the existing session system.
 */

import { Hono } from "hono";
import { waitUntil } from "cloudflare:workers";
import {
	ATProtoOAuthProvider,
	createAtcutePermissionSetResolver,
} from "@getcirrus/oauth-provider";
import type {
	OAuthStorage,
	LexiconPermissionSet,
	PermissionSetResolver,
} from "@getcirrus/oauth-provider";
import { PlcFallbackDidDocumentResolver } from "./plc-fallback-resolver.js";
import { verifyPasswordHash } from "./password";
import type { PDSEnv } from "./types";
import type { AccountDurableObject } from "./account-do";
import { getHandle } from "./xrpc/identity";
import {
	getAuthenticationOptions,
	verifyPasskeyAuthentication,
	type AuthenticationResponseJSON,
} from "./passkey";
import { isSpacesEnabled } from "./features.js";
import {
	oauthStorageForTenant,
	unindexOAuthTokens,
} from "./tenant-token-index";
import {
	createWebSession,
	rememberedAccounts,
	revokeWebSession,
	selectRememberedAccount,
} from "./web-session";
import { resolveTenant } from "./tenant-admin";
import { createAccessToken, createRefreshToken } from "./session";

/**
 * Build a network-backed permission-set resolver. Constructed once per
 * isolate; `@atcute/lexicon-resolver` is stateless beyond the cache it
 * doesn't have, so it's safe to share.
 */
let networkPermissionSetResolver: PermissionSetResolver | undefined;
function getNetworkPermissionSetResolver(): PermissionSetResolver {
	if (!networkPermissionSetResolver) {
		networkPermissionSetResolver = createAtcutePermissionSetResolver({
			dohUrl: "https://mozilla.cloudflare-dns.com/dns-query",
			didDocumentResolver: new PlcFallbackDidDocumentResolver(),
		});
	}
	return networkPermissionSetResolver;
}

/**
 * Wrap the network-backed resolver in a DO-SQLite cache implementing
 * stale-while-revalidate semantics from the atproto permission spec
 * (24h soft / 90d hard). Stale-entry refreshes use the Workers global
 * `waitUntil` so they outlive the request that triggered them, and an
 * in-memory in-flight map ensures concurrent stale hits coalesce into a
 * single network fetch.
 *
 * The cache is keyed by DID as well as NSID because a Worker isolate can
 * serve many tenant accounts, each with an independent SQLite cache.
 */
const inflightRefresh = new Map<string, Promise<LexiconPermissionSet | null>>();

function createCachedPermissionSetResolver(
	accountDO: DurableObjectStub<AccountDurableObject>,
	did: string,
): PermissionSetResolver {
	const network = getNetworkPermissionSetResolver();
	const fetchAndStore = (
		nsid: Parameters<PermissionSetResolver["resolve"]>[0],
	): Promise<LexiconPermissionSet | null> => {
		const cacheKey = `${did}:${nsid}`;
		const existing = inflightRefresh.get(cacheKey);
		if (existing) return existing;
		const p = (async () => {
			try {
				const fresh = await network.resolve(nsid);
				if (fresh)
					await accountDO
						.authStore()
						.savePermissionSet(nsid, fresh as LexiconPermissionSet);
				return fresh;
			} finally {
				inflightRefresh.delete(cacheKey);
			}
		})();
		inflightRefresh.set(cacheKey, p);
		return p;
	};
	return {
		async resolve(nsid) {
			const cached = await accountDO.authStore().getPermissionSet(nsid);
			if (cached && !cached.stale) return cached.set;
			if (cached?.stale) {
				waitUntil(
					fetchAndStore(nsid).catch(() => {
						// stale-while-revalidate: drop refresh errors silently;
						// next request will retry.
					}),
				);
				return cached.set;
			}
			return fetchAndStore(nsid);
		},
		// Space type declarations resolve at consent and grant time only —
		// low volume, so no DO cache layer.
		resolveSpaceDeclaration: network.resolveSpaceDeclaration
			? (nsid) => network.resolveSpaceDeclaration!(nsid)
			: undefined,
	};
}

/**
 * Get the OAuth provider for the given environment
 * Exported for use in auth middleware for token verification
 */
export function getProvider(env: PDSEnv): ATProtoOAuthProvider {
	const accountDO = getAccountDO(env);
	// Pipelined stub: methods called on it are sent together with the
	// authStore() call, so handing it out synchronously costs no extra
	// round trip. In multi-tenant mode the wrapper also writes the
	// tenant token index when tokens are issued (see
	// tenant-token-index.ts); single-account storage passes through.
	const storage: OAuthStorage = oauthStorageForTenant(
		env,
		accountDO.authStore(),
	);
	const issuer = `https://${env.PDS_HOSTNAME}`;

	return new ATProtoOAuthProvider({
		storage,
		issuer,
		dpopRequired: true,
		enablePAR: true,
		// Password verification for authorization
		verifyUser: async (password: string, authFactorToken?: string) => {
			const storedPasswordHash = await accountDO.account().getPasswordHash();
			const passwordHash = storedPasswordHash ?? env.PASSWORD_HASH;
			if (!env.DID || !passwordHash) return null;
			const valid = await verifyPasswordHash(password, passwordHash);
			if (!valid) return null;
			// TOTP second factor, same rule as createSession. Throwing
			// surfaces a precise message on the consent page instead of
			// a misleading "Invalid password".
			const { verifyTotpFactor } = await import("./xrpc/server");
			const factor = await verifyTotpFactor(
				{ env } as never,
				accountDO,
				authFactorToken,
			);
			if (!factor.ok) {
				throw new Error(
					factor.error === "AuthFactorTokenRequired"
						? "Enter your two-factor authentication code"
						: "Invalid two-factor authentication code",
				);
			}
			return {
				sub: env.DID,
				handle: await getHandle(env, accountDO),
			};
		},
		// 7-day remembered browser sign-in (see web-session.ts). The
		// current user only counts when it is this tenant: authorize
		// runs against the tenant resolved from login_hint or cookie.
		getCurrentUser: async (request: Request) => {
			if (!env.DID) return null;
			const accounts = await rememberedAccounts(env, request).catch(() => []);
			const match = accounts.find((account) => account.did === env.DID);
			return match ? { sub: match.did, handle: match.handle } : null;
		},
		getRememberedUsers: async (request: Request) => {
			const accounts = await rememberedAccounts(env, request).catch(() => []);
			return accounts.map((account) => ({
				sub: account.did,
				handle: account.handle,
			}));
		},
		onUserAuthenticated: async (user, request: Request) =>
			createWebSession(env, request, user.sub, user.handle).catch(() => null),
		selectAccountUrl: "/oauth/select-account",
		// Passkey authentication options
		getPasskeyOptions: async (): Promise<Record<string, unknown> | null> => {
			if (!env.DID) return null;
			const options = await getAuthenticationOptions(
				accountDO,
				env.PDS_HOSTNAME,
			);
			return options as Record<string, unknown> | null;
		},
		// Passkey verification
		verifyPasskey: async (response, challenge: string) => {
			if (!env.DID) return null;
			const result = await verifyPasskeyAuthentication(
				accountDO,
				env.PDS_HOSTNAME,
				response as AuthenticationResponseJSON,
				challenge,
			);
			if (!result.success) return null;
			return {
				sub: env.DID,
				handle: await getHandle(env, accountDO),
			};
		},
		// DO-SQLite-cached permission-set resolver for `include:` scopes.
		permissionSetResolver:
			env.MULTI_TENANT === "true" && !env.DID
				? getNetworkPermissionSetResolver()
				: createCachedPermissionSetResolver(accountDO, env.DID),
		// space: scopes parse and grant only when the spaces alpha is on.
		spacesEnabled: isSpacesEnabled(env),
	});
}

// Module-level reference to getAccountDO for the exported getProvider function
let getAccountDO: (env: PDSEnv) => DurableObjectStub<AccountDurableObject>;

/**
 * Create OAuth routes for the PDS
 *
 * This creates a Hono sub-app with all OAuth endpoints:
 * - GET /.well-known/oauth-authorization-server - Server metadata
 * - GET /oauth/authorize - Authorization endpoint
 * - POST /oauth/authorize - Handle authorization consent
 * - POST /oauth/token - Token endpoint
 * - POST /oauth/par - Pushed Authorization Request
 *
 * @param accountDOGetter Function to get the account DO stub
 */
export function createOAuthApp(
	accountDOGetter: (env: PDSEnv) => DurableObjectStub<AccountDurableObject>,
) {
	// Store reference for the exported getProvider function
	getAccountDO = accountDOGetter;

	const oauth = new Hono<{ Bindings: PDSEnv }>();

	// OAuth server metadata
	oauth.get("/.well-known/oauth-authorization-server", (c) => {
		const provider = getProvider(c.env);
		return provider.handleMetadata();
	});

	// JWKS endpoint (empty — Cirrus signs tokens with HS256)
	oauth.get("/oauth/jwks", (c) => {
		const provider = getProvider(c.env);
		return provider.handleJwks();
	});

	// Protected resource metadata (for token introspection discovery)
	oauth.get("/.well-known/oauth-protected-resource", (c) => {
		const issuer = `https://${c.env.PDS_HOSTNAME}`;
		return c.json({
			resource: issuer,
			authorization_servers: [issuer],
			scopes_supported: [
				"atproto",
				"transition:generic",
				"transition:chat.bsky",
			],
		});
	});

	// Authorization endpoint
	oauth.get("/oauth/authorize", async (c) => {
		// Messaging platform link preview bots pre-fetch URLs shared in DMs and
		// channels, which consumes the one-time PAR request URI before the user
		// can open it. Return a minimal HTML page for known preview bots instead
		// of processing the OAuth request. Only specific messaging platforms are
		// matched — generic crawlers and spiders should consume the token since
		// an unknown bot hitting an OAuth URL is legitimately suspicious.
		const ua = c.req.header("User-Agent") ?? "";
		if (
			/TelegramBot|Slackbot|Discordbot|Twitterbot|facebookexternalhit|WhatsApp/i.test(
				ua,
			)
		) {
			return c.html(`<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>Cirrus Authorization</title>
	<meta name="description" content="Cirrus PDS authorization page. Open this link in your browser to continue.">
	<meta property="og:title" content="Cirrus Authorization">
	<meta property="og:description" content="Open this link in your browser to continue.">
</head>
<body>
	<p>Open this link in your browser to continue.</p>
</body>
</html>`);
		}
		const provider = getProvider(c.env);
		return provider.handleAuthorize(c.req.raw);
	});

	oauth.post("/oauth/authorize", async (c) => {
		const provider = getProvider(c.env);
		return provider.handleAuthorize(c.req.raw);
	});

	// Passkey authentication endpoint
	oauth.post("/oauth/passkey-auth", async (c) => {
		const provider = getProvider(c.env);
		return provider.handlePasskeyAuth(c.req.raw);
	});

	// Token endpoint
	oauth.post("/oauth/token", async (c) => {
		const provider = getProvider(c.env);
		return provider.handleToken(c.req.raw);
	});

	// Pushed Authorization Request endpoint
	oauth.post("/oauth/par", async (c) => {
		const provider = getProvider(c.env);
		return provider.handlePAR(c.req.raw);
	});

	// UserInfo endpoint (OpenID Connect)
	// Returns user claims for the authenticated user
	oauth.get("/oauth/userinfo", async (c) => {
		const provider = getProvider(c.env);
		const tokenData = await provider.verifyAccessToken(c.req.raw);

		if (!tokenData) {
			return c.json(
				{
					error: "invalid_token",
					error_description: "Invalid or expired token",
				},
				401,
			);
		}

		// Return OpenID Connect userinfo response
		// sub is required, we also include preferred_username (handle)
		return c.json({
			sub: tokenData.sub,
			preferred_username: await getHandle(c.env, getAccountDO(c.env)),
		});
	});

	// Token revocation endpoint
	oauth.post("/oauth/revoke", async (c) => {
		// Parse the token from the request
		// RFC 7009 requires application/x-www-form-urlencoded, we also accept JSON
		const contentType = c.req.header("Content-Type") ?? "";
		let token: string | undefined;

		try {
			if (contentType.includes("application/json")) {
				const json = await c.req.json();
				token = json.token;
			} else if (contentType.includes("application/x-www-form-urlencoded")) {
				const form = await c.req.formData();
				const formToken = form.get("token");
				token = typeof formToken === "string" ? formToken : undefined;
			} else if (!contentType) {
				// No Content-Type: treat as empty body (no token)
				token = undefined;
			} else {
				return c.json(
					{
						error: "invalid_request",
						error_description:
							"Content-Type must be application/x-www-form-urlencoded (per RFC 7009) or application/json",
					},
					400,
				);
			}
		} catch {
			return c.json(
				{
					error: "invalid_request",
					error_description: "Failed to parse request body",
				},
				400,
			);
		}

		if (!token) {
			// Per RFC 7009, return 200 even if no token provided
			return c.json({});
		}

		// Try to revoke the token (RFC 7009 accepts both access and refresh tokens)
		try {
			const accountDO = getAccountDO(c.env);

			// Resolve the pair before revoking so both halves can be
			// removed from the tenant token index. An expired access token
			// no longer resolves, but revoking by its value still marks
			// the row revoked.
			const tokenData =
				(await accountDO.authStore().getTokenByAccess(token)) ??
				(await accountDO.authStore().getTokenByRefresh(token));
			await accountDO.authStore().revokeToken(tokenData?.accessToken ?? token);
			await unindexOAuthTokens(c.env, [
				token,
				tokenData?.accessToken,
				tokenData?.refreshToken,
			]);
		} catch {
			// Unknown token in multi-tenant mode resolves to no account;
			// RFC 7009 still requires a 200 so revocation is idempotent
			// and doesn't leak whether the token ever existed.
		}

		// Always return success (per RFC 7009)
		return c.json({});
	});

	// Account picker: move the chosen remembered account to the front
	// of the cookie, then return to the authorize page, where tenant
	// resolution picks it up. SameSite=Lax keeps cross-site POSTs from
	// carrying the cookie, so this cannot be driven by another site.
	oauth.post("/oauth/select-account", async (c) => {
		const form = await c.req.formData().catch(() => null);
		const did = form?.get("did");
		const returnTo = form?.get("return_to");
		if (typeof did !== "string") return c.text("Missing did", 400);
		const cookie = await selectRememberedAccount(c.env, c.req.raw, did);
		if (!cookie) return c.text("Unknown remembered account", 400);
		const target =
			typeof returnTo === "string" && returnTo.startsWith("/oauth/authorize")
				? returnTo
				: "/account";
		return new Response(null, {
			status: 302,
			headers: { Location: target, "Set-Cookie": cookie },
		});
	});

	// Account portal session: who this browser is remembered as.
	oauth.get("/account/session", async (c) => {
		const accounts = await rememberedAccounts(c.env, c.req.raw).catch(() => []);
		return c.json({
			accounts: accounts.map((account) => ({
				did: account.did,
				handle: account.handle,
				expiresAt: account.expiresAt,
			})),
		});
	});

	oauth.post("/account/session/logout", async (c) => {
		const body = await c.req
			.json<{ did?: string }>()
			.catch(() => ({}) as { did?: string });
		const cookie = await revokeWebSession(c.env, c.req.raw, body.did);
		const response = c.json({});
		response.headers.append("Set-Cookie", cookie);
		return response;
	});

	// Mint portal API tokens from the remembered browser session, so
	// /account opens signed in for 7 days without a password.
	oauth.post("/account/session/token", async (c) => {
		const accounts = await rememberedAccounts(c.env, c.req.raw).catch(() => []);
		const current = accounts[0];
		if (!current) {
			return c.json(
				{ error: "AuthenticationRequired", message: "Not signed in" },
				401,
			);
		}
		const tenant = await resolveTenant(c.env, current.did).catch(() => null);
		if (!tenant) {
			return c.json(
				{ error: "AuthenticationRequired", message: "Unknown account" },
				401,
			);
		}
		const tenantEnv: PDSEnv = {
			...c.env,
			DID: tenant.did,
			HANDLE: tenant.handle,
			JWT_SECRET: tenant.config.jwtSecret,
			SIGNING_KEY: tenant.config.signingKey,
		};
		const accountDO = getAccountDO(tenantEnv);
		await accountDO.configureAccount({
			did: tenant.did,
			signingKey: tenant.config.signingKey,
		});
		const serviceDid = `did:web:${c.env.PDS_HOSTNAME}`;
		const sid = crypto.randomUUID();
		const accessJti = crypto.randomUUID();
		const refreshJti = crypto.randomUUID();
		const accessJwt = await createAccessToken(
			tenant.config.jwtSecret,
			tenant.did,
			serviceDid,
			{ sessionId: sid, jti: accessJti },
		);
		const refreshJwt = await createRefreshToken(
			tenant.config.jwtSecret,
			tenant.did,
			serviceDid,
			{ sessionId: sid, jti: refreshJti },
		);
		const now = Date.now();
		await accountDO.account().recordSessionTokens([
			{ jti: accessJti, sid, kind: "access", expiresAt: now + 120 * 60_000 },
			{
				jti: refreshJti,
				sid,
				kind: "refresh",
				expiresAt: now + 90 * 24 * 60 * 60_000,
			},
		]);
		return c.json({
			accessJwt,
			refreshJwt,
			handle: tenant.handle,
			did: tenant.did,
		});
	});

	return oauth;
}
