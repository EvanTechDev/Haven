// Public API
export { AccountDurableObject } from "./account-do";
export { TenantDirectoryDurableObject } from "./tenant-directory";
export { SpaceDurableObject, SpaceIndexDurableObject } from "./spaces";
export type { PDSEnv, DataLocation } from "./types";

import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import { env as _env } from "cloudflare:workers";
import { Secp256k1Keypair } from "@atproto/crypto";
import { isDid, isHandle } from "@atcute/lexicons/syntax";
import {
	requireAuth,
	requireAccountScope,
	requireFullSession,
	requireScope,
	setAuthAccountDOGetter,
} from "./middleware/auth";
import { checkRateLimit, rateLimitBucket } from "./rate-limit";
import {
	BodyTooLargeError,
	maxBodyBytesForPath,
	readBodyWithLimit,
} from "./http-body";
import { validateClaimableHandle } from "./handle-policy";
import { passwordValidationError, verifyPasswordHash } from "./password";
import { DidResolver } from "./did-resolver";
import { WorkersDidCache } from "./did-cache";
import {
	handleXrpcProxy,
	handleGetFeedProxy,
	handleCreateReportProxy,
} from "./xrpc-proxy";
import { createOAuthApp } from "./oauth";
import { rememberedAccounts } from "./web-session";
import * as sync from "./xrpc/sync";
import * as repo from "./xrpc/repo";
import * as server from "./xrpc/server";
import * as identity from "./xrpc/identity";
import * as passkey from "./passkey";
import {
	renderPasskeyRegistrationPage,
	renderPasskeyErrorPage,
	getPasskeyUiCsp,
	PASSKEY_ERROR_CSP,
} from "./passkey-ui";
import { renderDashboard } from "./dashboard";
import {
	createTenantAdminApp,
	createMigratedTenantAccount,
	createTenantAccount,
	verifyMigrationServiceJwt,
	deleteTenantAccount,
	resolveTenant,
	validTenantPassword,
	generateSpacesKem,
	updateTenantConfig,
	verifyHandleDns,
	isAdmin,
} from "./tenant-admin";
import {
	tenantDidForToken as lookupTenantDidForToken,
	tokenDigest,
	type TenantTokenKind,
} from "./tenant-token-index";
import type { AccountDurableObject } from "./account-do";
import {
	createSpacesApp,
	createSpacesAdminApp,
	createSpacesUnavailableApp,
} from "./spaces";
import type { PDSEnv } from "./types";

import { version } from "../package.json" with { type: "json" };
import { isSpacesEnabled } from "./features.js";
import { createParityRoutes } from "./parity-routes.js";
import { configurePlcRelay } from "./plc";

// Cast env to PDSEnv for type safety
const env = _env as PDSEnv;

// Validate required environment variables at module load
const required =
	env.MULTI_TENANT === "true"
		? (["PDS_HOSTNAME", "ADMIN_TOKEN", "ACCOUNT_ENCRYPTION_KEY"] as const)
		: ([
				"DID",
				"HANDLE",
				"PDS_HOSTNAME",
				"AUTH_TOKEN",
				"SIGNING_KEY",
				"SIGNING_KEY_PUBLIC",
				"JWT_SECRET",
				"PASSWORD_HASH",
			] as const);

for (const key of required) {
	if (!env[key]) {
		throw new Error(`Missing required environment variable: ${key}`);
	}
}

async function readBodyField(
	request: Request,
	field: string,
): Promise<string | undefined> {
	const contentType = request.headers.get("Content-Type") ?? "";
	if (contentType.includes("application/json")) {
		const body = await request
			.clone()
			.json<Record<string, unknown>>()
			.catch((): Record<string, unknown> => ({}));
		const value = body[field];
		return typeof value === "string" ? value : undefined;
	}
	if (
		contentType.includes("application/x-www-form-urlencoded") ||
		contentType.includes("multipart/form-data")
	) {
		const form = await request.clone().formData();
		const value = form.get(field);
		return typeof value === "string" ? value : undefined;
	}
	return undefined;
}

// Validate DID and handle formats
if (env.MULTI_TENANT !== "true" && !isDid(env.DID)) {
	throw new Error(`Invalid DID format: ${env.DID}`);
}
if (env.MULTI_TENANT !== "true" && !isHandle(env.HANDLE)) {
	throw new Error(`Invalid handle format: ${env.HANDLE}`);
}
if (
	env.MULTI_TENANT === "true" &&
	(env.ACCOUNT_ENCRYPTION_KEY?.length ?? 0) < 32
) {
	throw new Error("ACCOUNT_ENCRYPTION_KEY must contain at least 32 characters");
}
if (env.MULTI_TENANT === "true" && (env.ADMIN_TOKEN?.length ?? 0) < 32) {
	throw new Error("ADMIN_TOKEN must contain at least 32 characters");
}

const didResolver = new DidResolver({
	didCache: new WorkersDidCache(),
	timeout: 3000, // 3 second timeout for DID resolution
	plcUrl: "https://plc.directory",
});

// Lazy-loaded keypairs for service auth, isolated by each tenant's key.
const keypairPromises = new Map<string, Promise<Secp256k1Keypair>>();
function getKeypair(signingKey = env.SIGNING_KEY): Promise<Secp256k1Keypair> {
	let keypairPromise = keypairPromises.get(signingKey);
	if (!keypairPromise) {
		keypairPromise = Secp256k1Keypair.import(signingKey);
		keypairPromises.set(signingKey, keypairPromise);
		if (keypairPromises.size > 32) {
			const oldest = keypairPromises.keys().next().value;
			if (oldest) keypairPromises.delete(oldest);
		}
	} else {
		keypairPromises.delete(signingKey);
		keypairPromises.set(signingKey, keypairPromise);
	}
	return keypairPromise;
}

/** Domains under which tenant handles may be created. */
export function handleDomains(env: PDSEnv): string[] {
	if (env.HANDLE_DOMAINS) {
		return env.HANDLE_DOMAINS.split(",")
			.map((d) => d.trim().toLowerCase())
			.filter(Boolean);
	}
	const host = env.PDS_HOSTNAME.toLowerCase();
	const parent = host.split(".").slice(1).join(".");
	return parent ? [parent] : [host];
}

const app = new Hono<{ Bindings: PDSEnv }>();

// CORS middleware for all routes
app.use(
	"*",
	cors({
		origin: "*",
		allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
		// Note: No allowHeaders; using "*" wildcard doesn't cover Authorization, so let Hono reflect the requested headers instead
		// A space MAC is an HTTP message signature over a header describing
		// the commit or record; a browser syncer must read all three.
		exposeHeaders: [
			"Content-Type",
			"atproto-space-commit",
			"atproto-space-record",
			"signature-input",
			"signature",
		],
		maxAge: 86400,
	}),
);

// Rate limiting (per-isolate fixed windows by IP + endpoint bucket)
// and request-body ceilings run before tenant resolution so abusive
// requests cost almost nothing.
app.use("*", async (c, next) => {
	configurePlcRelay({
		url: c.env.PLC_RELAY_URL,
		secret: c.env.PLC_RELAY_SECRET,
	});
	const bucket = rateLimitBucket(c.req.path);
	if (bucket) {
		const decision = checkRateLimit(
			bucket,
			c.req.header("CF-Connecting-IP") ?? null,
		);
		if (!decision.allowed) {
			return c.json(
				{
					error: "RateLimitExceeded",
					message: "Too many requests, slow down",
				},
				429,
				{ "Retry-After": String(decision.retryAfterSeconds) },
			);
		}
	}
	if (c.req.method === "POST" || c.req.method === "PUT") {
		const limit = maxBodyBytesForPath(c.req.path, c.env);
		const declared = Number(c.req.header("Content-Length"));
		if (Number.isFinite(declared) && declared > limit) {
			return c.json(
				{
					error: "RequestTooLarge",
					message: `Request body exceeds maximum of ${limit} bytes`,
				},
				413,
			);
		}
		const contentType = c.req.header("Content-Type") ?? "";
		const bulk =
			c.req.path.endsWith("/com.atproto.repo.uploadBlob") ||
			c.req.path.endsWith("/com.atproto.repo.importRepo");
		if (
			!bulk &&
			(contentType.includes("application/json") ||
				contentType.includes("application/x-www-form-urlencoded"))
		) {
			// Chunked JSON/form bodies carry no content-length; read a
			// clone with a hard cap so handlers never buffer unbounded.
			try {
				await readBodyWithLimit(c.req.raw.clone(), limit);
			} catch (err) {
				if (err instanceof BodyTooLargeError) {
					return c.json(
						{
							error: "RequestTooLarge",
							message: `Request body exceeds maximum of ${limit} bytes`,
						},
						413,
					);
				}
				throw err;
			}
		}
	}
	await next();
});

if (env.MULTI_TENANT === "true") {
	app.route("/", createTenantAdminApp());
	const indexedAuthTokens = new Set<string>();
	const configuredTenants = new Set<string>();
	// Resolve a tenant DID from an opaque token (OAuth access/refresh,
	// passkey registration, static auth token). Uses the directory token
	// index — written at OAuth issuance time, see tenant-token-index.ts —
	// and falls back to scanning accounts for tokens issued before the
	// index existed (or whose index write failed), backfilling on a hit.
	async function tenantDidForToken(
		env: PDSEnv,
		token: string,
		kind: TenantTokenKind,
	): Promise<string | null> {
		const tenants = env.TENANTS!.get(env.TENANTS!.idFromName("directory"));
		// Legacy scan only inside the TOKEN_SCAN_UNTIL window; after it
		// an index miss rejects without touching tenant accounts.
		const scanUntil = Number(env.TOKEN_SCAN_UNTIL);
		return lookupTenantDidForToken(
			{
				directory: tenants,
				allowLegacyScan: Number.isFinite(scanUntil) && Date.now() < scanUntil,
				scanAccount: async (did, candidate, candidateKind) => {
					const tenant = await resolveTenant(env, did);
					if (!tenant) return false;
					if (candidateKind === "auth-token") {
						return tenant.config.authToken === candidate;
					}
					const tenantEnv: PDSEnv = {
						...env,
						DID: tenant.did,
						HANDLE: tenant.handle,
						SIGNING_KEY: tenant.config.signingKey,
					};
					const stub = getAccountDO(tenantEnv, tenant.did);
					await stub.configureAccount({
						did: tenant.did,
						signingKey: tenant.config.signingKey,
						initialActive: !tenant.config.migrationPending,
					});
					if (candidateKind === "oauth-code") {
						return !!(await stub.authStore().getAuthCode(candidate));
					}
					if (candidateKind === "oauth-refresh") {
						return !!(await stub.authStore().getTokenByRefresh(candidate));
					}
					if (candidateKind === "oauth-access") {
						return !!(await stub.authStore().getTokenByAccess(candidate));
					}
					return stub.account().hasPasskeyToken(candidate);
				},
			},
			token,
			kind,
		);
	}

	app.use("*", async (c, next) => {
		if (c.req.path.startsWith("/admin/")) return next();

		const authorization = c.req.header("Authorization") ?? "";
		const bearer = authorization.replace(/^(Bearer|DPoP) /, "");
		const identityFromToken = jwtIdentity(bearer);
		const url = new URL(c.req.url);
		let identifier =
			url.searchParams.get("did") ??
			url.searchParams.get("repo") ??
			url.searchParams.get("handle") ??
			url.searchParams.get("login_hint") ??
			identityFromToken;

		// Space methods whose operator is the space authority (or, for
		// credential revocation, the addressed repo host), not the
		// token issuer/subject: authorizeSpaceSync carries no session,
		// listWriters' credential sub is the space URI, and inbound
		// notify service JWTs are issued by the *other* party.
		const spaceMethod =
			(c.req.path.split("/").pop() ?? "").split(".").pop() ?? "";
		const authorityHosted = new Set([
			"authorizeSpaceSync",
			"listWriters",
			"notifyRepoUpdate",
			"getSpace",
			"exportSpaceMeta",
			"listMembers",
		]);
		if (
			c.req.path.startsWith("/xrpc/com.atproto.space.") ||
			c.req.path.startsWith("/xrpc/com.atproto.memberspace.")
		) {
			let spaceUri = url.searchParams.get("space");
			if (!spaceUri && c.req.method === "POST") {
				spaceUri = (await readBodyField(c.req.raw, "space")) ?? null;
			}
			const authority = spaceUri?.startsWith("at:space/")
				? spaceUri.split("/")[1]
				: null;
			if (authorityHosted.has(spaceMethod) && authority) {
				identifier = authority;
			} else if (spaceMethod === "notifyCredentialsRevoked") {
				const aud = jwtAudience(bearer);
				if (aud) identifier = aud.split("#")[0]!;
			} else if (
				!url.searchParams.get("repo") &&
				identifier?.startsWith("at:space/")
			) {
				// Credential reads without a repo param: operator is the
				// credential audience (repo author) header.
				const audience = c.req.header("Atproto-Space-Audience");
				if (audience) identifier = audience;
			}
		}

		if (!identifier && c.req.path === "/oauth/passkey-auth") {
			// login_hint / request_uri ride inside oauthParams.
			const body = await c.req.raw
				.clone()
				.json<{ oauthParams?: Record<string, string> }>()
				.catch(() => ({}) as { oauthParams?: Record<string, string> });
			identifier = body.oauthParams?.login_hint ?? null;
			if (!identifier && body.oauthParams?.request_uri && c.env.TENANTS) {
				const directory = c.env.TENANTS.get(
					c.env.TENANTS.idFromName("directory"),
				);
				const par = await directory
					.oauthGetPAR(body.oauthParams.request_uri)
					.catch(() => null);
				identifier = par?.params?.login_hint ?? null;
			}
		}

		if (
			!identifier &&
			(c.req.path === "/oauth/par" || c.req.path === "/oauth/authorize")
		) {
			// login_hint arrives in the PAR form body, and authorize
			// carries only the request_uri — resolve the tenant from
			// the stored PAR params so login/consent run against the
			// right account. Without a hint the request stays
			// tenant-less and only shared pre-auth state is touched.
			identifier = (await readBodyField(c.req.raw, "login_hint")) ?? null;
			if (!identifier) {
				const requestUri =
					url.searchParams.get("request_uri") ??
					(await readBodyField(c.req.raw, "request_uri"));
				if (requestUri && c.env.TENANTS) {
					const directory = c.env.TENANTS.get(
						c.env.TENANTS.idFromName("directory"),
					);
					const par = await directory.oauthGetPAR(requestUri).catch(() => null);
					identifier = par?.params?.login_hint ?? null;
				}
			}
		}

		if (
			!identifier &&
			(c.req.path === "/oauth/authorize" ||
				c.req.path === "/oauth/passkey-auth")
		) {
			// No login_hint: fall back to the browser's remembered
			// 7-day sign-in so consent runs against that account.
			const remembered = await rememberedAccounts(c.env, c.req.raw).catch(
				() => [],
			);
			identifier = remembered[0]?.did ?? null;
		}

		if (!identifier && c.req.path === "/oauth/token") {
			const code = await readBodyField(c.req.raw, "code");
			if (code) {
				identifier = await tenantDidForToken(c.env, code, "oauth-code");
			}
		}

		if (!identifier && c.req.path === "/oauth/token") {
			const refreshToken = await readBodyField(c.req.raw, "refresh_token");
			if (refreshToken) {
				identifier = await tenantDidForToken(
					c.env,
					refreshToken,
					"oauth-refresh",
				);
			}
		}

		if (!identifier && bearer && !identityFromToken && c.env.TENANTS) {
			identifier = await tenantDidForToken(c.env, bearer, "auth-token");
		}

		if (
			!identifier &&
			bearer &&
			!identityFromToken &&
			c.env.TENANTS &&
			!c.req.path.startsWith("/oauth/")
		) {
			identifier = await tenantDidForToken(c.env, bearer, "oauth-access");
		}

		if (!identifier && c.req.path === "/oauth/revoke") {
			const revokeToken = await readBodyField(c.req.raw, "token");
			if (revokeToken) {
				identifier =
					(await tenantDidForToken(c.env, revokeToken, "oauth-access")) ??
					(await tenantDidForToken(c.env, revokeToken, "oauth-refresh"));
			}
		}
		if (!identifier && c.req.path.includes("createSession")) {
			identifier = (await readBodyField(c.req.raw, "identifier")) ?? null;
		}
		if (!identifier && c.req.path.startsWith("/passkey/register")) {
			const registrationToken =
				url.searchParams.get("token") ??
				(
					await c.req.raw
						.clone()
						.json<{ token?: string }>()
						.catch((): { token?: string } => ({}))
				).token;
			if (registrationToken && c.env.TENANTS) {
				identifier = await tenantDidForToken(
					c.env,
					registrationToken,
					"passkey",
				);
			}
		}
		if (
			!identifier &&
			(c.req.path === "/.well-known/did.json" ||
				c.req.path === "/.well-known/atproto-did")
		) {
			identifier = new URL(c.req.url).hostname;
		}
		if (!identifier && c.req.path.endsWith("/resolveHandle")) {
			identifier = url.searchParams.get("handle");
		}

		let tenantResolved = false;
		if (identifier) {
			const tenant = await resolveTenant(c.env, identifier);
			if (tenant) {
				tenantResolved = true;
				const tenantEnv: PDSEnv = {
					...c.env,
					DID: tenant.did,
					HANDLE: tenant.handle,
					INITIAL_ACTIVE: tenant.config.migrationPending
						? "false"
						: c.env.INITIAL_ACTIVE,
					AUTH_TOKEN: tenant.config.authToken,
					SIGNING_KEY: tenant.config.signingKey,
					SIGNING_KEY_PUBLIC: tenant.config.signingKeyPublic,
					JWT_SECRET: tenant.config.jwtSecret,
					PASSWORD_HASH: tenant.config.passwordHash,
					SPACES_KEM_KEY: tenant.config.spacesKemKey,
					SPACES_KEM_KEY_PUBLIC: tenant.config.spacesKemKeyPublic,
				};
				if (
					isSpacesEnabled(c.env) &&
					!tenant.config.spacesKemKey &&
					tenant.config.enabled
				) {
					const kem = await generateSpacesKem();
					await updateTenantConfig(
						c.env,
						tenant.did,
						tenant.handle,
						{ ...tenant.config, ...kem },
						true,
					);
					tenantEnv.SPACES_KEM_KEY = kem.spacesKemKey;
					tenantEnv.SPACES_KEM_KEY_PUBLIC = kem.spacesKemKeyPublic;
				}
				c.env = tenantEnv;
				// Index the static auth token once per isolate so bearer routing
				// finds this tenant without a scan. Avoid a directory write on
				// every request.
				if (tenant.config.authToken && c.env.TENANTS) {
					const cacheKey = `${tenant.did}:${await tokenDigest(tenant.config.authToken)}`;
					if (!indexedAuthTokens.has(cacheKey)) {
						indexedAuthTokens.add(cacheKey);
						const directory = c.env.TENANTS.get(
							c.env.TENANTS.idFromName("directory"),
						);
						const hash = await tokenDigest(tenant.config.authToken);
						directory
							.putTokenIndex(hash, tenant.did, "auth-token")
							.catch(() => {
								indexedAuthTokens.delete(cacheKey);
							});
					}
				}
				const configureKey = `${tenant.did}:${tenant.config.signingKey}`;
				if (!configuredTenants.has(configureKey)) {
					const accountDO = getAccountDO(tenantEnv, tenant.did);
					await accountDO.configureAccount({
						did: tenant.did,
						signingKey: tenant.config.signingKey,
						initialActive: !tenant.config.migrationPending,
					});
					configuredTenants.add(configureKey);
				}
			}
		}
		// Fail closed: without a resolved tenant there is no account
		// credential to check against. Authenticated requests and login
		// attempts for unknown tenants are rejected rather than falling
		// back to any static worker-level credentials.
		const parityAdminOrPublicPath =
			c.req.path.startsWith("/xrpc/com.atproto.admin.") ||
			c.req.path.startsWith("/xrpc/internal.pds.") ||
			c.req.path.startsWith("/xrpc/com.atproto.temp.") ||
			c.req.path.endsWith("/com.atproto.server.reserveSigningKey") ||
			c.req.path.endsWith("/com.atproto.server.reserveKemKey") ||
			c.req.path.endsWith("/com.atproto.server.requestPasswordReset") ||
			c.req.path.endsWith("/com.atproto.server.resetPassword") ||
			c.req.path.endsWith("/com.atproto.server.createInviteCode") ||
			c.req.path.endsWith("/com.atproto.server.createInviteCodes");
		if (
			!tenantResolved &&
			c.req.header("Authorization") &&
			!c.req.path.endsWith("createAccount") &&
			!parityAdminOrPublicPath
		) {
			return c.json(
				{
					error: "AuthenticationRequired",
					message: "Unknown account",
				},
				401,
			);
		}
		await next();
	});
}

// Helper to get Account DO stub with optional data location
function getAccountDO(env: PDSEnv, tenantDid = env.DID) {
	const location = env.DATA_LOCATION;
	const accountName =
		env.MULTI_TENANT === "true" ? (tenantDid ?? "account") : "account";
	if (!accountName) {
		throw new Error("A tenant DID is required to select an account repository");
	}

	// "eu" is a jurisdiction (hard guarantee), everything else is a hint (best-effort)
	if (location === "eu") {
		const namespace = env.ACCOUNT.jurisdiction("eu");
		return namespace.get(namespace.idFromName(accountName));
	}

	// Location hints (or "auto"/undefined = no constraint)
	const id = env.ACCOUNT.idFromName(accountName);
	if (location && location !== "auto") {
		return env.ACCOUNT.get(id, { locationHint: location });
	}

	return env.ACCOUNT.get(id);
}

setAuthAccountDOGetter((env) => getAccountDO(env));

async function getTenantAccountDO(
	env: PDSEnv,
	did: string,
): Promise<DurableObjectStub<AccountDurableObject> | null> {
	const tenant = await resolveTenant(env, did);
	if (!tenant) return null;
	const tenantEnv: PDSEnv = {
		...env,
		DID: tenant.did,
		HANDLE: tenant.handle,
		SIGNING_KEY: tenant.config.signingKey,
	};
	const accountDO = getAccountDO(tenantEnv, tenant.did);
	await accountDO.configureAccount({
		did: tenant.did,
		signingKey: tenant.config.signingKey,
		initialActive: !tenant.config.migrationPending,
	});
	return accountDO;
}

function jwtAudience(token: string): string | null {
	try {
		const payload = token.split(".")[1];
		if (!payload) return null;
		const decoded = JSON.parse(
			atob(payload.replace(/-/g, "+").replace(/_/g, "/")),
		) as { aud?: string };
		return decoded.aud ?? null;
	} catch {
		return null;
	}
}

function jwtIdentity(token: string): string | null {
	try {
		const payload = token.split(".")[1];
		if (!payload) return null;
		const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
		const decoded = JSON.parse(atob(normalized)) as {
			sub?: string;
			iss?: string;
		};
		return decoded.sub ?? decoded.iss ?? null;
	} catch {
		return null;
	}
}

app.get("/admin/overview", async (c) => {
	const multiTenant = c.env.MULTI_TENANT === "true";
	if (multiTenant && !isAdmin(c.req.raw, c.env)) {
		return c.json(
			{ error: "AuthenticationRequired", message: "Admin token required" },
			401,
		);
	}
	const bindings = {
		account: Boolean(c.env.ACCOUNT),
		blobs: Boolean(c.env.BLOBS),
		tenants: Boolean(c.env.TENANTS),
		spaces: Boolean(c.env.SPACES),
		spacesIndex: Boolean(c.env.SPACES_INDEX),
	};
	let accounts: number | undefined;
	let enabledAccounts: number | undefined;
	let status = "ok";
	let storage: Awaited<
		ReturnType<Awaited<ReturnType<typeof getAccountDO>>["getSystemStats"]>
	> | null = null;
	let firehose: {
		latestSeq: number | null;
		subscribers: number;
	} | null = null;
	if (multiTenant && c.env.TENANTS) {
		try {
			const directory = c.env.TENANTS.get(
				c.env.TENANTS.idFromName("directory"),
			);
			const list = await directory.listAccounts();
			accounts = list.length;
			enabledAccounts = list.filter((account) => account.enabled).length;
		} catch {
			status = "unhealthy";
		}
	} else if (!multiTenant) {
		try {
			const accountDO = getAccountDO(c.env);
			await accountDO.healthCheck();
			storage = await accountDO.getSystemStats().catch(() => null);
			const fs = await accountDO.getFirehoseStatus().catch(() => null);
			if (fs) {
				firehose = {
					latestSeq: fs.latestSeq,
					subscribers: fs.subscribers.length,
				};
			}
		} catch {
			status = "unhealthy";
		}
	}

	let r2: { objects: number; bytes: number; truncated: boolean } | null = null;
	if (c.env.BLOBS) {
		try {
			let cursor: string | undefined;
			let objects = 0;
			let bytes = 0;
			let truncated = false;
			// Bound the scan so a huge bucket cannot stall the overview.
			for (let page = 0; page < 10; page++) {
				const listed = await c.env.BLOBS.list({ limit: 1000, cursor });
				for (const object of listed.objects) {
					objects++;
					bytes += object.size;
				}
				if (!listed.truncated) break;
				if (page === 9) {
					truncated = true;
					break;
				}
				cursor = listed.cursor;
			}
			r2 = { objects, bytes, truncated };
		} catch {
			r2 = { objects: 0, bytes: 0, truncated: false };
		}
	}

	let spacesStats: Record<string, unknown> | null = null;
	if (!multiTenant && c.env.SPACES_INDEX) {
		try {
			const indexDO = c.env.SPACES_INDEX.get(
				c.env.SPACES_INDEX.idFromName("spaces"),
			);
			spacesStats = (await indexDO.rpcStats()) as unknown as Record<
				string,
				unknown
			>;
		} catch {
			spacesStats = null;
		}
	}

	const emailConfigured = Boolean(c.env.RESEND_API_KEY || c.env.EMAIL_API_KEY);

	return c.json(
		{
			status,
			version: `cirrus ${version}`,
			multiTenant,
			spacesEnabled: isSpacesEnabled(c.env),
			spacesConfigured: Boolean(c.env.SPACES && c.env.SPACES_INDEX),
			spaces: {
				enabled: isSpacesEnabled(c.env),
				configured: Boolean(c.env.SPACES && c.env.SPACES_INDEX),
				encryptionConfigured: Boolean(c.env.SPACES_KEM_KEY),
				...(spacesStats ?? {}),
			},
			email: {
				configured: emailConfigured,
				provider: emailConfigured ? "resend" : null,
				from: c.env.EMAIL_FROM ?? `noreply@${c.env.PDS_HOSTNAME}`,
			},
			r2,
			storage,
			firehose,
			bindings,
			...(accounts !== undefined ? { accounts, enabledAccounts } : {}),
		},
		200,
		{ "Cache-Control": "no-store" },
	);
});

// DID document for did:web resolution
app.get("/.well-known/did.json", async (c) => {
	if (c.env.MULTI_TENANT === "true") {
		const host = new URL(c.req.url).hostname;
		if (host === c.env.PDS_HOSTNAME) {
			// The PDS service DID document (did:web:<pds hostname>):
			// service entry only, no account verification method.
			return c.json({
				"@context": ["https://www.w3.org/ns/did/v1"],
				id: `did:web:${c.env.PDS_HOSTNAME}`,
				service: [
					{
						id: "#atproto_pds",
						type: "AtprotoPersonalDataServer",
						serviceEndpoint: `https://${c.env.PDS_HOSTNAME}`,
					},
				],
			});
		}
		// did:web tenant: DID is did:web:<host>, resolved by Host header.
		// The middleware already resolved the tenant env by hostname.
		if (!c.env.DID?.startsWith("did:web:")) return c.notFound();
		return c.json(identity.buildDidDocument(c.env, c.env.HANDLE));
	}
	const handle = await identity.getHandle(c.env, getAccountDO(c.env));
	return c.json(identity.buildDidDocument(c.env, handle));
});

// Handle verification for AT Protocol
app.get("/.well-known/atproto-did", (c) => {
	if (c.env.MULTI_TENANT === "true") {
		if (!c.env.DID) return c.notFound();
		return new Response(c.env.DID, {
			headers: { "Content-Type": "text/plain" },
		});
	}
	return new Response(c.env.DID, {
		headers: { "Content-Type": "text/plain" },
	});
});

// Health check - AT Protocol standard path
app.get("/xrpc/_health", async (c) => {
	try {
		if (c.env.MULTI_TENANT === "true") {
			await c.env
				.TENANTS!.get(c.env.TENANTS!.idFromName("directory"))
				.listAccounts();
			return c.json({ status: "ok", version: `cirrus ${version}` });
		}
		const accountDO = getAccountDO(c.env);
		await accountDO.healthCheck();
		return c.json({ status: "ok", version: `cirrus ${version}` });
	} catch {
		return c.json({ status: "unhealthy", version: `cirrus ${version}` }, 503);
	}
});

// Homepage
app.get("/", async (c) => {
	if (c.env.MULTI_TENANT === "true") {
		return c.html(
			`<!doctype html><html><head><title>Cirrus PDS</title></head><body><h1>Cirrus PDS</h1><p>Invite-managed multi-user Personal Data Server.</p></body></html>`,
		);
	}
	const handle = await identity.getHandle(c.env, getAccountDO(c.env));
	const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>☁️</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
	min-height: 100vh;
	display: flex;
	flex-direction: column;
	justify-content: center;
	align-items: center;
	font-family: ui-monospace, 'Cascadia Code', 'Source Code Pro', Menlo, Consolas, 'DejaVu Sans Mono', monospace;
	background: #f0f0f0;
	color: #000;
	padding: 2rem;
}
.cloud { font-size: clamp(4rem, 15vw, 10rem); line-height: 1; }
.name { font-size: clamp(1.5rem, 5vw, 3rem); font-weight: 700; letter-spacing: 0.2em; margin: 1rem 0; }
.what { font-size: clamp(0.8rem, 2vw, 1rem); color: #666; max-width: 300px; text-align: center; }
.handle { font-size: clamp(0.9rem, 2.5vw, 1.2rem); margin-top: 2rem; padding: 0.5rem 1rem; border: 2px solid #000; }
:is(.handle, .name) a { color: inherit; text-decoration: none; }
:is(.handle, .name) a:hover { text-decoration: underline; }
.version { position: fixed; bottom: 1rem; right: 1rem; font-size: 0.7rem; color: #999; }
</style>
</head>
<body>
<div class="cloud">☁️</div>
<div class="name"><a href="https://github.com/ascorbic/cirrus">CIRRUS</a></div>
<div class="what">a personal data server for the atmosphere</div>
<div class="handle"><a href="https://bsky.app/profile/${handle}" target="_blank">@${handle}</a></div>
<div class="version">v${version}</div>
</body>
</html>`;
	return c.html(html);
});

// Status dashboard
app.get("/status", async (c) => {
	if (c.env.MULTI_TENANT === "true") {
		return c.json({
			status: "ok",
			version: `cirrus ${version}`,
			multiTenant: true,
		});
	}
	return c.html(
		renderDashboard({
			hostname: c.env.PDS_HOSTNAME,
			handle: await identity.getHandle(c.env, getAccountDO(c.env)),
			did: c.env.DID,
			version,
			spacesEnabled: isSpacesEnabled(c.env),
		}),
	);
});

// Sync endpoints (federation)
app.get("/xrpc/com.atproto.sync.getRepo", (c) =>
	sync.getRepo(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.sync.getRepoStatus", (c) =>
	sync.getRepoStatus(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.sync.getLatestCommit", (c) =>
	sync.getLatestCommit(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.sync.getBlocks", (c) =>
	sync.getBlocks(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.sync.getBlob", (c) =>
	sync.getBlob(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.sync.listRepos", async (c) => {
	if (c.env.MULTI_TENANT !== "true") {
		return sync.listRepos(c, getAccountDO(c.env));
	}
	const limitParam = Number(c.req.query("limit"));
	const limit =
		Number.isFinite(limitParam) && limitParam > 0
			? Math.min(Math.floor(limitParam), 1000)
			: 500;
	const cursor = c.req.query("cursor");
	const accounts = (
		await c.env
			.TENANTS!.get(c.env.TENANTS!.idFromName("directory"))
			.listAccounts()
	)
		.filter((a) => a.enabled)
		.sort((a, b) => (a.did < b.did ? -1 : 1))
		.filter((a) => !cursor || a.did > cursor);
	const page = accounts.slice(0, limit);
	const repos: Array<{
		did: string;
		head: string | null;
		rev: string | null;
		active: boolean;
		status?: string;
	}> = [];
	const CONCURRENCY = 10;
	for (let start = 0; start < page.length; start += CONCURRENCY) {
		const chunk = page.slice(start, start + CONCURRENCY);
		const results = await Promise.all(
			chunk.map(async (account) => {
				const tenant = await resolveTenant(c.env, account.did);
				if (!tenant) return null;
				const tenantEnv: PDSEnv = {
					...c.env,
					DID: tenant.did,
					HANDLE: tenant.handle,
					SIGNING_KEY: tenant.config.signingKey,
				};
				const stub = getAccountDO(tenantEnv, tenant.did);
				await stub.configureAccount({
					did: tenant.did,
					signingKey: tenant.config.signingKey,
					initialActive: !tenant.config.migrationPending,
				});
				const [status, accountStatus] = await Promise.all([
					stub.repo().getStatus(),
					stub.repo().getAccountStatus(),
				]);
				return {
					did: status.did,
					head: status.head,
					rev: status.rev,
					active: accountStatus.active,
					...(accountStatus.active
						? {}
						: { status: accountStatus.status ?? "deactivated" }),
				};
			}),
		);
		for (const repo of results) {
			if (repo) repos.push(repo);
		}
	}
	return c.json({
		repos,
		...(accounts.length > limit && page.length > 0
			? { cursor: page[page.length - 1]!.did }
			: {}),
	});
});
app.get("/xrpc/com.atproto.sync.listBlobs", (c) =>
	sync.listBlobs(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.sync.getRecord", (c) =>
	sync.getRecord(c, getAccountDO(c.env)),
);

// WebSocket firehose
app.get("/xrpc/com.atproto.sync.subscribeRepos", async (c) => {
	if (c.env.MULTI_TENANT === "true") {
		const directory = c.env.TENANTS!.get(
			c.env.TENANTS!.idFromName("directory"),
		);
		return directory.fetch(c.req.raw);
	}
	const upgradeHeader = c.req.header("Upgrade");
	if (upgradeHeader !== "websocket") {
		return c.json(
			{ error: "InvalidRequest", message: "Expected WebSocket upgrade" },
			400,
		);
	}

	// Use fetch() instead of RPC to avoid WebSocket serialization error
	const accountDO = getAccountDO(c.env);
	return accountDO.fetch(c.req.raw);
});

// Repository operations - handle local repo directly, proxy foreign DIDs to AppView
app.use("/xrpc/com.atproto.repo.describeRepo", async (c, next) => {
	const requestedRepo = c.req.query("repo");
	if (
		!requestedRepo ||
		requestedRepo === c.env.DID ||
		requestedRepo.toLowerCase() === c.env.HANDLE?.toLowerCase()
	) {
		return repo.describeRepo(c, getAccountDO(c.env));
	}
	await next();
});

app.use("/xrpc/com.atproto.repo.getRecord", async (c, next) => {
	const requestedRepo = c.req.query("repo");
	if (
		!requestedRepo ||
		requestedRepo === c.env.DID ||
		requestedRepo.toLowerCase() === c.env.HANDLE?.toLowerCase()
	) {
		return repo.getRecord(c, getAccountDO(c.env));
	}
	await next();
});

app.use("/xrpc/com.atproto.repo.listRecords", async (c, next) => {
	const requestedRepo = c.req.query("repo");
	if (
		!requestedRepo ||
		requestedRepo === c.env.DID ||
		requestedRepo.toLowerCase() === c.env.HANDLE?.toLowerCase()
	) {
		return repo.listRecords(c, getAccountDO(c.env));
	}
	await next();
});

// Write operations require authentication
app.post("/xrpc/com.atproto.repo.createRecord", requireAuth, (c) =>
	repo.createRecord(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.repo.deleteRecord", requireAuth, (c) =>
	repo.deleteRecord(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.repo.uploadBlob", requireAuth, (c) =>
	repo.uploadBlob(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.repo.applyWrites", requireAuth, (c) =>
	repo.applyWrites(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.repo.putRecord", requireAuth, (c) =>
	repo.putRecord(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.repo.importRepo", requireAuth, (c) =>
	repo.importRepo(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.repo.listMissingBlobs", requireAuth, (c) =>
	repo.listMissingBlobs(c, getAccountDO(c.env)),
);

// Server identity
app.get("/xrpc/com.atproto.server.describeServer", server.describeServer);
app.get(
	"/xrpc/com.atproto.server.getAccountInviteCodes",
	requireAuth,
	server.getAccountInviteCodes,
);

// Handle resolution
app.get("/xrpc/com.atproto.identity.resolveHandle", (c) =>
	identity.resolveHandle(c, getAccountDO(c.env)),
);

// Recommended PLC credentials for inbound migration
app.get(
	"/xrpc/com.atproto.identity.getRecommendedDidCredentials",
	requireAuth,
	(c) => identity.getRecommendedDidCredentials(c, getAccountDO(c.env)),
);

app.post("/xrpc/com.atproto.identity.updateHandle", requireAuth, (c) =>
	identity.updateHandle(c, getAccountDO(c.env)),
);

// Identity management for outbound migration
// These endpoints allow migrating FROM Cirrus to another PDS
app.post(
	"/xrpc/com.atproto.identity.requestPlcOperationSignature",
	requireAuth,
	(c) => identity.requestPlcOperationSignature(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.identity.signPlcOperation", requireAuth, (c) =>
	identity.signPlcOperation(c, getAccountDO(c.env)),
);
app.post(
	"/xrpc/com.atproto.identity.submitPlcOperation",
	requireAuth,
	identity.submitPlcOperation,
);
app.get("/xrpc/gg.mk.experimental.getMigrationToken", requireAuth, (c) =>
	identity.getMigrationToken(c, getAccountDO(c.env)),
);

// Standard invited account creation (multi-tenant). The recovery key is
// returned once in a non-standard field; standard clients ignore it,
// but it is the only copy — the PDS never stores it.
app.post("/xrpc/com.atproto.server.createAccount", async (c) => {
	if (c.env.MULTI_TENANT !== "true") {
		return c.json(
			{
				error: "MethodNotImplemented",
				message: "Account creation is invite-managed by the administrator",
			},
			501,
		);
	}
	const body = await c.req
		.json<{
			email?: string;
			handle?: string;
			password?: string;
			inviteCode?: string;
			verificationCode?: string;
			did?: string;
			plcOp?: unknown;
			recoveryKey?: string;
		}>()
		.catch(() => ({}) as Record<string, never>);
	const handle = body.handle?.toLowerCase();
	if (!handle || !isHandle(handle) || !validTenantPassword(body.password)) {
		return c.json(
			{
				error: "InvalidRequest",
				message:
					passwordValidationError(body.password) ??
					"A valid handle is required",
			},
			400,
		);
	}
	if (!body.inviteCode) {
		return c.json(
			{ error: "InvalidInviteCode", message: "An invite code is required" },
			400,
		);
	}
	const domains = handleDomains(c.env);
	if (!domains.some((d) => handle.endsWith(`.${d}`))) {
		return c.json(
			{
				error: "InvalidHandle",
				message: `Handle must be under one of: ${domains.join(", ")}`,
			},
			400,
		);
	}
	const claimError = validateClaimableHandle(c.env, handle);
	if (claimError) {
		return c.json({ error: "InvalidHandle", message: claimError }, 400);
	}
	if (
		body.email !== undefined &&
		(typeof body.email !== "string" ||
			!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(body.email))
	) {
		return c.json(
			{ error: "InvalidRequest", message: "Invalid email address" },
			400,
		);
	}
	if (body.did !== undefined) {
		// Inbound migration: bind the existing DID instead of minting a
		// new one. The service-auth JWT from the account's current PDS
		// proves control of the DID; the account is created deactivated
		// (migrationPending) for importRepo + PLC move + activateAccount.
		if (!isDid(body.did) || !body.did.startsWith("did:plc:")) {
			return c.json(
				{
					error: "InvalidRequest",
					message: "Migration requires an existing did:plc",
				},
				400,
			);
		}
		if (body.plcOp !== undefined) {
			return c.json(
				{
					error: "InvalidRequest",
					message:
						"plcOp in createAccount is not supported; sign the PLC operation via the current PDS after creating the account",
				},
				400,
			);
		}
		const authorization = c.req.header("Authorization") ?? "";
		const serviceJwt = authorization.replace(/^Bearer /, "");
		if (!serviceJwt || serviceJwt === authorization) {
			return c.json(
				{
					error: "AuthenticationRequired",
					message: "Migration requires a service-auth JWT from the current PDS",
				},
				401,
			);
		}
		try {
			await verifyMigrationServiceJwt(c.env, serviceJwt, body.did);
		} catch (error) {
			return c.json(
				{
					error: "AuthenticationRequired",
					message:
						error instanceof Error ? error.message : "Invalid service-auth JWT",
				},
				401,
			);
		}
		const migrated = await createMigratedTenantAccount(c.env, {
			invite: body.inviteCode,
			did: body.did,
			handle,
			password: body.password,
			email: body.email?.toLowerCase(),
		});
		if (!migrated.ok) {
			return c.json(
				{ error: migrated.error, message: migrated.message },
				migrated.status,
			);
		}
		const tenantEnv: PDSEnv = {
			...c.env,
			DID: migrated.did,
			HANDLE: migrated.handle,
			INITIAL_ACTIVE: "false",
			SIGNING_KEY: migrated.signingKey,
			JWT_SECRET: migrated.jwtSecret,
		};
		const accountDO = getAccountDO(tenantEnv, migrated.did);
		await accountDO.configureAccount({
			did: migrated.did,
			signingKey: migrated.signingKey,
			initialActive: false,
		});
		// No describeRepo here: it would lazily create an empty
		// genesis repo that importRepo then has to overwrite.
		if (body.email) {
			await accountDO.account().setEmail(body.email.toLowerCase());
		}
		const { accessJwt, refreshJwt } = await server.issueSession(
			{ env: tenantEnv } as never,
			accountDO,
			{},
		);
		return c.json({
			accessJwt,
			refreshJwt,
			handle: migrated.handle,
			did: migrated.did,
		});
	}
	const result = await createTenantAccount(c.env, {
		invite: body.inviteCode,
		handle,
		password: body.password,
		activate: false,
		email: body.email?.toLowerCase(),
	});
	if (!result.ok) {
		return c.json(
			{
				error: result.error,
				message: result.message,
				...(result.did ? { did: result.did } : {}),
				...(result.recoveryKey ? { recoveryKey: result.recoveryKey } : {}),
				...(result.operation ? { operation: result.operation } : {}),
			},
			result.status,
		);
	}
	// Initialize the repository and record the email if provided.
	const tenantEnv: PDSEnv = {
		...c.env,
		DID: result.did,
		HANDLE: result.handle,
		SIGNING_KEY: result.signingKey,
		JWT_SECRET: result.jwtSecret,
	};
	const accountDO = getAccountDO(tenantEnv, result.did);
	await accountDO.configureAccount({
		did: result.did,
		signingKey: result.signingKey,
	});
	await accountDO.repo().describeRepo();
	if (body.email) {
		await accountDO.account().setEmail(body.email.toLowerCase());
	}
	// Ownership of the handle must be proven before the account is
	// activated or a session is issued. Accounts created here stay
	// disabled until the DNS TXT record verifies; a failed lookup leaves
	// the account recoverable by verifying the handle later as admin.
	let verification: "verified" | string | null;
	try {
		verification = await verifyHandleDns(result.handle, result.did);
	} catch {
		verification = "dns-error";
	}
	if (verification !== "verified") {
		return c.json(
			{
				error: "HandleVerificationFailed",
				message:
					"Add the DNS TXT record _atproto.<handle> = did=<DID>, then ask the administrator to verify the handle to activate the account.",
				did: result.did,
				handle: result.handle,
				recoveryKey: result.recoveryKey,
			},
			400,
		);
	}
	if (c.env.TENANTS) {
		const directory = c.env.TENANTS.get(c.env.TENANTS.idFromName("directory"));
		await directory.setAccountEnabled(result.did, true);
	}
	const { accessJwt, refreshJwt } = await server.issueSession(
		{ env: tenantEnv } as never,
		accountDO,
		{},
	);
	return c.json({
		accessJwt,
		refreshJwt,
		handle: result.handle,
		did: result.did,
		recoveryKey: result.recoveryKey,
	});
});

// Session management
app.post("/xrpc/com.atproto.server.createSession", (c) =>
	server.createSession(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.refreshSession", (c) =>
	server.refreshSession(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.server.getSession", (c) =>
	server.getSession(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.deleteSession", (c) =>
	server.deleteSession(c, getAccountDO(c.env)),
);

// Account deletion: full password session + password confirmation.
// Emits #account(deleted), then wipes directory/DO/spaces/blobs.
app.post("/xrpc/com.atproto.server.deleteAccount", requireAuth, async (c) => {
	const scopeError = requireFullSession(c as never);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ password?: unknown }>()
		.catch(() => ({}) as { password?: unknown });
	const storedPasswordHash = await getAccountDO(c.env)
		.account()
		.getPasswordHash();
	const passwordHash = storedPasswordHash ?? c.env.PASSWORD_HASH;
	if (
		typeof body.password !== "string" ||
		!(await verifyPasswordHash(body.password, passwordHash))
	) {
		return c.json(
			{
				error: "AuthenticationRequired",
				message: "Invalid password",
			},
			401,
		);
	}
	if (c.env.MULTI_TENANT === "true") {
		await deleteTenantAccount(c.env, c.env.DID);
	} else {
		const accountDO = getAccountDO(c.env);
		await accountDO.repo().emitAccountDeleted();
		if (c.env.BLOBS) {
			let cursor: string | undefined;
			for (;;) {
				const listed = await c.env.BLOBS.list({
					prefix: `${c.env.DID}/`,
					cursor,
					limit: 500,
				});
				if (listed.objects.length > 0) {
					await c.env.BLOBS.delete(listed.objects.map((o) => o.key));
				}
				if (!listed.truncated) break;
				cursor = listed.cursor;
			}
		}
		await accountDO.wipeAllData();
	}
	return c.json({});
});

// App passwords
app.post("/xrpc/com.atproto.server.createAppPassword", requireAuth, (c) =>
	server.createAppPassword(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.server.listAppPasswords", requireAuth, (c) =>
	server.listAppPasswords(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.revokeAppPassword", requireAuth, (c) =>
	server.revokeAppPassword(c, getAccountDO(c.env)),
);

// TOTP two-factor management
app.post("/xrpc/com.atproto.server.setupTotp", requireAuth, (c) =>
	server.setupTotp(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.enableTotp", requireAuth, (c) =>
	server.enableTotp(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.disableTotp", requireAuth, (c) =>
	server.disableTotp(c, getAccountDO(c.env)),
);
app.get("/xrpc/com.atproto.server.getTotpStatus", requireAuth, (c) =>
	server.getTotpStatus(c, getAccountDO(c.env)),
);

// Account lifecycle
app.get("/xrpc/com.atproto.server.checkAccountStatus", requireAuth, (c) =>
	server.checkAccountStatus(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.activateAccount", requireAuth, (c) =>
	server.activateAccount(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.deactivateAccount", requireAuth, (c) =>
	server.deactivateAccount(c, getAccountDO(c.env)),
);
app.post("/xrpc/gg.mk.experimental.resetMigration", requireAuth, (c) =>
	server.resetMigration(c, getAccountDO(c.env)),
);
// Single-user operator recovery for a lost authenticator. Requires a
// full-trust credential (static AUTH_TOKEN or password session, never
// app password/OAuth) plus the account password for confirmation.
app.post("/xrpc/gg.mk.experimental.adminResetTotp", requireAuth, async (c) => {
	const scopeError = requireFullSession(c as never);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ password?: unknown }>()
		.catch(() => ({}) as { password?: unknown });
	const accountDO = getAccountDO(c.env);
	const storedPasswordHash = await accountDO.account().getPasswordHash();
	const passwordHash = storedPasswordHash ?? c.env.PASSWORD_HASH;
	if (
		typeof body.password !== "string" ||
		!(await verifyPasswordHash(body.password, passwordHash))
	) {
		return c.json(
			{ error: "AuthenticationRequired", message: "Invalid password" },
			401,
		);
	}
	await accountDO.account().clearTotp();
	return c.json({ enabled: false });
});
app.post("/xrpc/com.atproto.server.requestEmailUpdate", requireAuth, (c) =>
	server.requestEmailUpdate(c, getAccountDO(c.env)),
);
app.post(
	"/xrpc/com.atproto.server.requestEmailConfirmation",
	requireAuth,
	(c) => server.requestEmailConfirmation(c, getAccountDO(c.env)),
);
app.post("/xrpc/com.atproto.server.updateEmail", requireAuth, (c) =>
	server.updateEmail(c, getAccountDO(c.env)),
);

// Service auth - used by clients to get JWTs for external services (video, etc.)
app.get(
	"/xrpc/com.atproto.server.getServiceAuth",
	requireAuth,
	server.getServiceAuth,
);

// Actor preferences
app.get("/xrpc/app.bsky.actor.getPreferences", requireAuth, async (c) => {
	const scopeError = requireScope(c as never, (perms) =>
		perms.assertRpc({
			lxm: "app.bsky.actor.getPreferences",
			aud: "did:web:api.bsky.app#bsky_appview",
		}),
	);
	if (scopeError) return scopeError;
	const accountDO = getAccountDO(c.env);
	const preferences = await accountDO.account().getPreferences();
	return c.json({ preferences });
});
app.post("/xrpc/app.bsky.actor.putPreferences", requireAuth, async (c) => {
	const scopeError = requireScope(c as never, (perms) =>
		perms.assertRpc({
			lxm: "app.bsky.actor.putPreferences",
			aud: "did:web:api.bsky.app#bsky_appview",
		}),
	);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ preferences?: unknown }>()
		.catch(() => ({}) as { preferences?: unknown });
	if (!Array.isArray(body.preferences)) {
		return c.json(
			{ error: "InvalidRequest", message: "preferences must be an array" },
			400,
		);
	}
	const accountDO = getAccountDO(c.env);
	await accountDO.account().putPreferences(body.preferences as never);
	return c.json({});
});

// Age assurance (stub - self-hosted users are pre-verified)
app.get("/xrpc/app.bsky.ageassurance.getState", requireAuth, (c) => {
	return c.json({
		state: {
			status: "assured",
			access: "full",
			lastInitiatedAt: new Date().toISOString(),
		},
		metadata: {
			accountCreatedAt: new Date().toISOString(),
		},
	});
});

// Emit identity event to refresh handle verification with relays
app.post(
	"/xrpc/gg.mk.experimental.emitIdentityEvent",
	requireAuth,
	async (c) => {
		const scopeError = requireAccountScope(c as never, "status", "manage");
		if (scopeError) return scopeError;
		const accountDO = getAccountDO(c.env);
		const handle = await identity.getHandle(c.env, accountDO);
		const result = await accountDO.repo().emitIdentityEvent(handle);
		return c.json(result);
	},
);

// Firehose status (authenticated)
app.get(
	"/xrpc/gg.mk.experimental.getFirehoseStatus",
	requireAuth,
	async (c) => {
		const scopeError = requireAccountScope(c as never, "status", "read");
		if (scopeError) return scopeError;
		const accountDO = getAccountDO(c.env);
		return c.json(await accountDO.getFirehoseStatus());
	},
);

// ============================================
// Passkey Routes
// ============================================

// Initialize passkey registration (authenticated)
app.post("/passkey/init", requireAuth, async (c) => {
	const scopeError = requireFullSession(c as never);
	if (scopeError) return scopeError;
	const accountDO = getAccountDO(c.env);
	const body = await c.req
		.json<{ name?: string }>()
		.catch(() => ({}) as { name?: string });
	try {
		const result = await passkey.initPasskeyRegistration(
			accountDO,
			c.env.PDS_HOSTNAME,
			c.env.DID,
			body.name,
		);
		// Index the registration token for multi-tenant routing.
		const token = (result as { token?: string }).token;
		if (token && c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await c.env.TENANTS.get(c.env.TENANTS.idFromName("directory"))
				.putTokenIndex(await tokenDigest(token), c.env.DID, "passkey")
				.catch(() => {});
		}
		return c.json(result);
	} catch (err) {
		console.error("Passkey init error:", err);
		return c.json(
			{ error: "PasskeyInitFailed", message: "Passkey init failed" },
			500,
		);
	}
});

// Passkey registration page (GET - renders UI)
app.get("/passkey/register", async (c) => {
	const token = c.req.query("token");
	if (!token) {
		return c.html(
			renderPasskeyErrorPage(
				"missing_token",
				"No registration token provided.",
			),
			400,
			{ "Content-Security-Policy": PASSKEY_ERROR_CSP },
		);
	}

	const accountDO = getAccountDO(c.env);
	const options = await passkey.getRegistrationOptions(
		accountDO,
		c.env.PDS_HOSTNAME,
		c.env.DID,
		token,
	);

	if (!options) {
		return c.html(
			renderPasskeyErrorPage(
				"invalid_token",
				"Invalid or expired registration token.",
			),
			400,
			{ "Content-Security-Policy": PASSKEY_ERROR_CSP },
		);
	}

	const csp = await getPasskeyUiCsp();
	return c.html(
		renderPasskeyRegistrationPage({
			options,
			token,
			handle: await identity.getHandle(c.env, accountDO),
		}),
		200,
		{ "Content-Security-Policy": csp },
	);
});

// Complete passkey registration (POST - receives WebAuthn response)
app.post("/passkey/register", async (c) => {
	const body = await c.req.json<{
		token: string;
		response: any;
	}>();

	if (!body.token || !body.response) {
		return c.json({ success: false, error: "Missing token or response" }, 400);
	}

	const accountDO = getAccountDO(c.env);
	// Name comes from the token (set during init)
	const result = await passkey.completePasskeyRegistration(
		accountDO,
		c.env.PDS_HOSTNAME,
		body.token,
		body.response,
	);

	if (result.success) {
		return c.json({ success: true });
	} else {
		return c.json({ success: false, error: result.error }, 400);
	}
});

// List passkeys (authenticated)
app.get("/passkey/list", requireAuth, async (c) => {
	const scopeError = requireFullSession(c as never);
	if (scopeError) return scopeError;
	const accountDO = getAccountDO(c.env);
	const passkeys = await passkey.listPasskeys(accountDO);
	return c.json({ passkeys });
});

// Delete passkey (authenticated)
app.post("/passkey/delete", requireAuth, async (c) => {
	const scopeError = requireFullSession(c as never);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ id?: string }>()
		.catch(() => ({}) as { id?: string });
	if (!body.id) {
		return c.json({ success: false, error: "Missing passkey ID" }, 400);
	}

	const accountDO = getAccountDO(c.env);
	const deleted = await passkey.deletePasskey(accountDO, body.id);
	return c.json({ success: deleted });
});

// OAuth 2.1 endpoints for "Login with Bluesky"
const oauthApp = createOAuthApp(getAccountDO);
app.route("/", oauthApp);

// Atproto spaces (alpha). When the flag is off none of the space or
// memberspace routes are registered, so they fall through to the proxy
// like any unknown method, and the DID document says nothing about spaces.
//
// The bindings check must not throw: deploy-time startup validation
// evaluates this scope with vars visible but Durable Object bindings not
// yet materialized, and a real misconfiguration should degrade spaces to
// 503s rather than fail worker startup.
if (isSpacesEnabled(env)) {
	if (env.SPACES && env.SPACES_INDEX) {
		// Build the spaces app per tenant DID (cached): operator identity,
		// signing/KEM keys and the space index are all tenant-scoped.
		const spacesApps = new Map<string, ReturnType<typeof createSpacesApp>>();
		// Multi-tenant space requests that resolve to no tenant still answer
		// unauthenticated calls the way the reference PDS does (AuthMissing /
		// MissingJwt), instead of leaking the tenant-routing failure. Requests
		// carrying a credential, a service JWT, or a delegation token keep the
		// Unknown account answer: their authentication is addressed to a
		// specific account this host may simply not serve.
		async function unknownTenantSpaceResponse(c: Context): Promise<Response> {
			const unknown = () =>
				c.json(
					{ error: "AuthenticationRequired", message: "Unknown account" },
					401,
				);
			const method = (c.req.path.split("/").pop() ?? "").split(".").pop() ?? "";
			if (method === "authorizeSpaceSync") {
				// Reference PDS validates the body before tenant routing:
				// missing required keys answer 400 InvalidRequest even
				// when the space authority is not served here. Clients
				// (e.g. Comail) probe with an empty body to detect Spaces
				// support, so this ordering is observable.
				const body = await c.req.raw
					.clone()
					.json<Record<string, unknown>>()
					.catch(() => ({}) as Record<string, unknown>);
				for (const key of ["space", "credentialKey"] as const) {
					if (typeof body[key] !== "string" || body[key].length === 0) {
						return c.json(
							{
								error: "InvalidRequest",
								message: `Missing required key "${key}" at $`,
							},
							400,
						);
					}
				}
				return unknown();
			}
			const notify =
				method === "notifyRepoUpdate" || method === "notifyCredentialsRevoked";
			const auth = c.req.header("Authorization");
			if (!auth) {
				if (notify) {
					return c.json({ error: "MissingJwt", message: "missing jwt" }, 401);
				}
				if (method === "listWriters") {
					return c.json(
						{ error: "MissingJwt", message: "missing space credential" },
						401,
					);
				}
				return c.json(
					{ error: "AuthMissing", message: "Authentication Required" },
					401,
				);
			}
			const parts = auth.split(" ");
			if (parts.length !== 2 || !parts[0] || !parts[1]) {
				return c.json(
					{ error: "InvalidToken", message: "Malformed authorization header" },
					400,
				);
			}
			const scheme = parts[0].toLowerCase();
			if (scheme === "atproto-space-credential") return unknown();
			if (scheme === "dpop") {
				if (notify) {
					return c.json({ error: "MissingJwt", message: "missing jwt" }, 401);
				}
				if (method === "listWriters") {
					return c.json(
						{ error: "MissingJwt", message: "missing space credential" },
						401,
					);
				}
				const identity = jwtIdentity(parts[1]);
				if (
					identity &&
					(await resolveTenant(env, identity).catch(() => null))
				) {
					return unknown();
				}
				return c.json(
					{
						error: "invalid_token",
						message:
							parts[1].split(".").length !== 3
								? "Malformed token"
								: "Invalid access token",
					},
					401,
				);
			}
			if (scheme !== "bearer") {
				return c.json(
					{
						error: "InvalidToken",
						message: `Unsupported authorization type: ${parts[0]}`,
					},
					400,
				);
			}
			if (notify) {
				return parts[1].split(".").length !== 3
					? c.json({ error: "BadJwt", message: "poorly formatted jwt" }, 401)
					: unknown();
			}
			if (method === "listWriters") {
				return c.json(
					{ error: "MissingJwt", message: "missing space credential" },
					401,
				);
			}
			const identity = jwtIdentity(parts[1]);
			if (identity && (await resolveTenant(env, identity).catch(() => null))) {
				return unknown();
			}
			return c.json(
				{ error: "InvalidToken", message: "Token could not be verified" },
				400,
			);
		}

		app.use("/xrpc/com.atproto.space.*", async (c, next) => {
			if (env.MULTI_TENANT === "true" && !c.env.DID) {
				return unknownTenantSpaceResponse(c);
			}
			const tenantEnv = c.env;
			let spacesApp = spacesApps.get(tenantEnv.DID ?? "");
			if (!spacesApp) {
				spacesApp = createSpacesApp({
					env: tenantEnv,
					didResolver,
					getKeypair: () => getKeypair(tenantEnv.SIGNING_KEY),
					isAccountActive: () =>
						getAccountDO(tenantEnv, tenantEnv.DID).repo().getActive(),
				});
				spacesApps.set(tenantEnv.DID ?? "", spacesApp);
			}
			return spacesApp.fetch(c.req.raw, c.env, c.executionCtx);
		});
		app.use("/xrpc/com.atproto.memberspace.*", async (c, next) => {
			if (env.MULTI_TENANT === "true" && !c.env.DID) {
				return unknownTenantSpaceResponse(c);
			}
			const tenantEnv = c.env;
			let spacesApp = spacesApps.get(tenantEnv.DID ?? "");
			if (!spacesApp) {
				spacesApp = createSpacesApp({
					env: tenantEnv,
					didResolver,
					getKeypair: () => getKeypair(tenantEnv.SIGNING_KEY),
					isAccountActive: () =>
						getAccountDO(tenantEnv, tenantEnv.DID).repo().getActive(),
				});
				spacesApps.set(tenantEnv.DID ?? "", spacesApp);
			}
			return spacesApp.fetch(c.req.raw, c.env, c.executionCtx);
		});
	} else {
		console.error(
			"Spaces are enabled but the SPACES / SPACES_INDEX Durable Object bindings are missing. Space endpoints will return 503.",
		);
		app.route("/", createSpacesUnavailableApp());
	}
}
// The operator-only admin surface (spaces status and reset) mounts
// whenever the bindings exist, so `pds spaces reset` still works with the
// flag off or the space DOs in their schema-refusing state.
if (env.SPACES && env.SPACES_INDEX) {
	// Per-tenant admin app: the space index DO and blob prefix are
	// keyed by tenant DID, so build (and cache) the app from the
	// resolved tenant env (?did= resolves it in multi-tenant mode).
	const adminApps = new Map<string, ReturnType<typeof createSpacesAdminApp>>();
	app.use("/xrpc/gg.mk.experimental.getSpacesStatus", async (c) => {
		if (env.MULTI_TENANT === "true" && !c.env.DID) {
			return c.json(
				{
					error: "InvalidRequest",
					message: "Specify the tenant with ?did=",
				},
				400,
			);
		}
		const tenantEnv = c.env;
		let adminApp = adminApps.get(tenantEnv.DID ?? "");
		if (!adminApp) {
			adminApp = createSpacesAdminApp({
				env: tenantEnv,
				didResolver,
				getKeypair: () => getKeypair(tenantEnv.SIGNING_KEY),
				isAccountActive: () =>
					getAccountDO(tenantEnv, tenantEnv.DID).repo().getActive(),
			});
			adminApps.set(tenantEnv.DID ?? "", adminApp);
		}
		return adminApp.fetch(c.req.raw, c.env, c.executionCtx);
	});
	app.use("/xrpc/gg.mk.experimental.spacesReset", async (c) => {
		if (env.MULTI_TENANT === "true" && !c.env.DID) {
			return c.json(
				{
					error: "InvalidRequest",
					message: "Specify the tenant with ?did=",
				},
				400,
			);
		}
		const tenantEnv = c.env;
		let adminApp = adminApps.get(tenantEnv.DID ?? "");
		if (!adminApp) {
			adminApp = createSpacesAdminApp({
				env: tenantEnv,
				didResolver,
				getKeypair: () => getKeypair(tenantEnv.SIGNING_KEY),
				isAccountActive: () =>
					getAccountDO(tenantEnv, tenantEnv.DID).repo().getActive(),
			});
			adminApps.set(tenantEnv.DID ?? "", adminApp);
		}
		return adminApp.fetch(c.req.raw, c.env, c.executionCtx);
	});
}

// getFeed is proxied to the AppView but the service-auth JWT must be addressed
// to the feed generator, so it needs special handling ahead of the catch-all.
app.get("/xrpc/app.bsky.feed.getFeed", (c) =>
	handleGetFeedProxy(c, didResolver, getKeypair, async (collection, rkey) => {
		const result = await getAccountDO(c.env).repo().getRecord(collection, rkey);
		return result?.record;
	}),
);

// createReport routes to a moderation labeler, not the AppView. Clients can
// override the labeler with the atproto-proxy header.
app.post("/xrpc/com.atproto.moderation.createReport", (c) =>
	handleCreateReportProxy(c, didResolver, getKeypair),
);

app.route("/", createParityRoutes() as unknown as Hono<{ Bindings: PDSEnv }>);

// Proxy unhandled XRPC requests to services specified via atproto-proxy header
// or fall back to Bluesky services for backward compatibility
// Serve the built React admin and self-service account SPA when the ASSETS binding is configured.
// Workers Assets may return application/octet-stream when files were uploaded
// without content-type metadata, which makes browsers download the page
// instead of rendering it. Force the type from the file extension.
const ASSET_CONTENT_TYPES: Record<string, string> = {
	html: "text/html; charset=utf-8",
	js: "text/javascript; charset=utf-8",
	mjs: "text/javascript; charset=utf-8",
	css: "text/css; charset=utf-8",
	json: "application/json; charset=utf-8",
	svg: "image/svg+xml",
	png: "image/png",
	jpg: "image/jpeg",
	webp: "image/webp",
	ico: "image/x-icon",
	woff2: "font/woff2",
	map: "application/json; charset=utf-8",
};
function assetContentType(pathname: string): string | undefined {
	const ext = pathname.split(".").pop()?.toLowerCase();
	return ext ? ASSET_CONTENT_TYPES[ext] : undefined;
}
app.get("/admin/assets/*", async (c) => {
	if (!c.env.ASSETS) return c.notFound();
	const url = new URL(c.req.url);
	const res = await c.env.ASSETS.fetch(
		new Request(new URL(url.pathname, url.origin).toString(), {
			method: "GET",
		}),
	);
	if (!res.ok) return c.notFound();
	const headers = new Headers(res.headers);
	const contentType = assetContentType(url.pathname);
	if (contentType) headers.set("Content-Type", contentType);
	headers.set(
		"Cache-Control",
		url.pathname.startsWith("/admin/assets/")
			? "public, max-age=31536000, immutable"
			: "no-store",
	);
	return new Response(res.body, { status: res.status, headers });
});
const serveSpa = async (c: Context<{ Bindings: PDSEnv }>) => {
	if (!c.env.ASSETS) return c.notFound();
	const url = new URL(c.req.url);
	const res = await c.env.ASSETS.fetch(
		new Request(new URL("/admin/index.html", url.origin).toString(), {
			method: "GET",
		}),
	);
	if (!res.ok) return c.notFound();
	const headers = new Headers(res.headers);
	headers.set("Content-Type", "text/html; charset=utf-8");
	headers.set("Cache-Control", "no-store");
	return new Response(res.body, { status: res.status, headers });
};
app.get("/admin", (c) => serveSpa(c));
app.get("/admin/", (c) => serveSpa(c));
app.get("/admin/*", (c) => serveSpa(c));
app.get("/account", (c) => serveSpa(c));
app.get("/account/*", (c) => serveSpa(c));
app.all("/xrpc/*", (c) => handleXrpcProxy(c, didResolver, getKeypair));

export default app;
