import type { Context } from "hono";
import { hashPassword } from "../password";
import { normalizeUserCode } from "../codes";
import { createWebSession, revokeWebSession } from "../web-session";
import type { AccountDurableObject } from "../account-do";
import { getHandle } from "./identity";
import { createServiceJwt, getSigningKeypair } from "../service-auth";
import { getProvider } from "../oauth";
import {
	createAccessToken,
	createRefreshToken,
	verifyPassword,
	verifyAccessToken,
	verifyRefreshToken,
	TokenExpiredError,
} from "../session";
import type { AppEnv, AuthedAppEnv } from "../types";
import {
	isScopedAppPassword,
	isSessionLive,
	requireAccountScope,
	requireFullSession,
	requireScope,
} from "../middleware/auth";
import { parseScope, ScopeParseError } from "@getcirrus/oauth-provider";
import {
	generateBackupCodes,
	generateTotpSecret,
	hashBackupCode,
	looksLikeBackupCode,
	totpUri,
	verifyTotpCode,
} from "../totp";
import { openTenantData, sealTenantData } from "../tenant-crypto";
import { blobQuotaBytes, blobUploadLimitBytes } from "../http-body";
import { handleDomains } from "../handle-policy";
import { isDid, isNsid } from "@atcute/lexicons/syntax";
import { isSpacesEnabled } from "../features.js";
import {
	emailProviderConfigured,
	generateEmailToken,
	hashEmailToken,
	sendBrandedEmail,
} from "../email.js";

/**
 * Generate an AT Protocol app password in the format xxxx-xxxx-xxxx-xxxx.
 * Uses crypto.getRandomValues for secure randomness.
 */
function generateAppPassword(): string {
	const chars = "abcdefghijklmnopqrstuvwxyz";
	const bytes = new Uint8Array(16);
	crypto.getRandomValues(bytes);
	const groups: string[] = [];
	for (let g = 0; g < 4; g++) {
		let segment = "";
		for (let i = 0; i < 4; i++) {
			segment += chars[bytes[g * 4 + i]! % chars.length];
		}
		groups.push(segment);
	}
	return groups.join("-");
}

/** Check if a string looks like an app password (xxxx-xxxx-xxxx-xxxx). */
// Bcrypt hash of a random throwaway password, compared against when the
// identifier is unknown so login timing does not reveal account existence.
const DUMMY_PASSWORD_HASH =
	"$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

function isAppPassword(password: string): boolean {
	return /^[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}$/.test(password);
}

export async function describeServer(c: Context<AppEnv>): Promise<Response> {
	const domains =
		c.env.MULTI_TENANT === "true"
			? handleDomains(c.env).map((d) => `.${d}`)
			: [];
	const contactEmail = c.env.CONTACT_EMAIL ?? c.env.EMAIL;
	return c.json({
		// The PDS's own service DID, never a tenant's: clients use it as
		// the audience for service auth and to identify the server.
		did: `did:web:${c.env.PDS_HOSTNAME}`,
		availableUserDomains: domains,
		inviteCodeRequired: c.env.MULTI_TENANT === "true",
		phoneVerificationRequired: false,
		// Non-standard but useful: blob ceilings clients can plan around.
		blobUploadLimit: blobUploadLimitBytes(c.env),
		accountBlobQuota: blobQuotaBytes(c.env),
		...(c.env.PRIVACY_POLICY_URL || c.env.TERMS_OF_SERVICE_URL
			? {
					links: {
						...(c.env.PRIVACY_POLICY_URL
							? { privacyPolicy: c.env.PRIVACY_POLICY_URL }
							: {}),
						...(c.env.TERMS_OF_SERVICE_URL
							? { termsOfService: c.env.TERMS_OF_SERVICE_URL }
							: {}),
					},
				}
			: {}),
		...(contactEmail ? { contact: { email: contactEmail } } : {}),
	});
}

const ACCESS_TTL_MS = 120 * 60 * 1000;
const REFRESH_TTL_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * Issue a session token pair and record both jtis server-side so the
 * login can be revoked (logout, rotation, app-password revocation,
 * password reset) instead of living until JWT expiry.
 */
export async function issueSession(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
	options: {
		appPassword?: boolean;
		appPasswordName?: string;
		sid?: string;
		scope?: string;
	},
): Promise<{ accessJwt: string; refreshJwt: string; sid: string }> {
	const serviceDid = `did:web:${c.env.PDS_HOSTNAME}`;
	const sid = options.sid ?? crypto.randomUUID();
	const accessJti = crypto.randomUUID();
	const refreshJti = crypto.randomUUID();
	const tokenOptions = {
		appPassword: options.appPassword,
		sessionId: sid,
		scope: options.scope,
	};
	const accessJwt = await createAccessToken(
		c.env.JWT_SECRET,
		c.env.DID,
		serviceDid,
		{ ...tokenOptions, jti: accessJti },
	);
	const refreshJwt = await createRefreshToken(
		c.env.JWT_SECRET,
		c.env.DID,
		serviceDid,
		{ ...tokenOptions, jti: refreshJti },
	);
	const now = Date.now();
	await accountDO.account().recordSessionTokens(
		[
			{ jti: accessJti, sid, kind: "access", expiresAt: now + ACCESS_TTL_MS },
			{
				jti: refreshJti,
				sid,
				kind: "refresh",
				expiresAt: now + REFRESH_TTL_MS,
			},
		],
		options.appPasswordName,
	);
	return { accessJwt, refreshJwt, sid };
}

/** Key sealing TOTP secrets at rest (tenant key, else the JWT secret). */
function totpSealKey(c: { env: AppEnv["Bindings"] }): string {
	return c.env.ACCOUNT_ENCRYPTION_KEY ?? c.env.JWT_SECRET;
}

export type TotpVerifyResult =
	| { ok: true }
	| { ok: false; error: "AuthFactorTokenRequired" | "InvalidAuthFactorToken" };

/**
 * Verify a second factor (TOTP code or one-time backup code) for an
 * account with TOTP enabled. Returns ok when TOTP is not enabled.
 * Enforces the failure lockout and step replay guard.
 */
export async function verifyTotpFactor(
	c: { env: AppEnv["Bindings"] },
	accountDO: DurableObjectStub<AccountDurableObject>,
	factor: string | undefined,
): Promise<TotpVerifyResult> {
	const state = await accountDO.account().getTotpState();
	if (!state.enabled || !state.secretEncrypted) return { ok: true };
	if (!factor) return { ok: false, error: "AuthFactorTokenRequired" };
	if (state.lockedUntil > Date.now()) {
		return { ok: false, error: "InvalidAuthFactorToken" };
	}
	let ok = false;
	if (looksLikeBackupCode(factor)) {
		ok = await accountDO
			.account()
			.consumeBackupCode(await hashBackupCode(factor));
	} else {
		const secret = await openTenantData(
			totpSealKey(c),
			state.secretEncrypted,
			`${c.env.DID}:totp`,
		).catch(() => null);
		const step = secret ? await verifyTotpCode(secret, factor) : null;
		if (step !== null) {
			ok = await accountDO.account().consumeTotpStep(step);
		}
	}
	if (!ok) {
		await accountDO.account().recordTotpFailure();
		return { ok: false, error: "InvalidAuthFactorToken" };
	}
	return { ok: true };
}

/**
 * Create a new session (login).
 * Accepts either the account password or an app password.
 */
export async function createSession(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const body = await c.req
		.json<{
			identifier?: unknown;
			password?: unknown;
			authFactorToken?: unknown;
			totpCode?: unknown;
		}>()
		.catch(
			() =>
				({}) as {
					identifier?: unknown;
					password?: unknown;
					authFactorToken?: unknown;
					totpCode?: unknown;
				},
		);
	const identifier = typeof body.identifier === "string" ? body.identifier : "";
	const password = typeof body.password === "string" ? body.password : "";
	// Official PDS field name is authFactorToken; totpCode is an alias.
	const authFactorToken =
		typeof body.authFactorToken === "string"
			? body.authFactorToken
			: typeof body.totpCode === "string"
				? body.totpCode
				: undefined;

	// One generic failure for every bad-credential shape (unknown
	// identifier, wrong password, wrong app password) so login cannot
	// be used to enumerate accounts. A dummy bcrypt compare keeps the
	// timing of the unknown-identifier path close to a real check.
	const invalid = () =>
		c.json(
			{
				error: "AuthenticationRequired",
				message: "Invalid identifier or password",
			},
			401,
		);
	if (!identifier || !password) return invalid();
	const storedPasswordHash = await accountDO.account().getPasswordHash();
	const passwordHash = storedPasswordHash ?? c.env.PASSWORD_HASH;
	if (!c.env.DID || !passwordHash) {
		// Unknown tenant: same generic failure, same bcrypt cost.
		await verifyPassword(password, DUMMY_PASSWORD_HASH);
		return invalid();
	}

	const handle = await getHandle(c.env, accountDO);
	const storedEmail = await accountDO.account().getEmail();
	const email = storedEmail || c.env.EMAIL;
	const normalized = identifier.trim().toLowerCase();
	const identifierMatches =
		normalized === handle.toLowerCase() ||
		normalized === c.env.DID.toLowerCase() ||
		(email !== undefined && normalized === email.toLowerCase());

	let usedAppPassword = false;
	let appPasswordName: string | undefined;
	let appPasswordScope: string | undefined;
	if (isAppPassword(password)) {
		const appPasswords = identifierMatches
			? await accountDO.account().getAppPasswordHashes()
			: [];
		for (const ap of appPasswords) {
			if (await verifyPassword(password, ap.passwordHash)) {
				usedAppPassword = true;
				appPasswordName = ap.name;
				appPasswordScope = ap.scope ?? undefined;
				break;
			}
		}
		if (!usedAppPassword) {
			if (!identifierMatches) {
				await verifyPassword(password, DUMMY_PASSWORD_HASH);
			}
			return invalid();
		}
	} else {
		const passwordValid = await verifyPassword(
			password,
			identifierMatches ? passwordHash : DUMMY_PASSWORD_HASH,
		);
		if (!identifierMatches || !passwordValid) return invalid();
	}

	// Second factor: required for account-password logins when TOTP is
	// enabled. App passwords are exempt, matching the reference PDS —
	// they are themselves scoped, revocable credentials, and requiring a
	// rotating code would break the non-interactive clients they exist
	// for. Scope-limiting an app password is the mitigation there.
	if (!usedAppPassword) {
		const factor = await verifyTotpFactor(c, accountDO, authFactorToken);
		if (!factor.ok) {
			return c.json(
				{
					error: factor.error,
					message:
						factor.error === "AuthFactorTokenRequired"
							? "A two-factor authentication code is required"
							: "Invalid two-factor authentication code",
				},
				401,
			);
		}
	}

	const status = await accountDO.repo().getAccountStatus();
	if (status.status === "takendown" || status.status === "suspended") {
		return c.json(
			{
				error: "AccountTakenDown",
				message: "Account has been taken down",
			},
			403,
		);
	}

	const { accessJwt, refreshJwt } = await issueSession(c, accountDO, {
		appPassword: usedAppPassword,
		appPasswordName,
		scope: appPasswordScope,
	});

	const response = c.json({
		accessJwt,
		refreshJwt,
		handle,
		did: c.env.DID,
		...(email ? { email } : {}),
		emailConfirmed: true,
		active: status.active,
		...(status.active ? {} : { status: status.status ?? "deactivated" }),
	});
	// Remember browser sign-ins for 7 days (OAuth authorize + account
	// portal). App passwords are for non-interactive clients: no cookie.
	if (!usedAppPassword) {
		const cookie = await createWebSession(
			c.env,
			c.req.raw,
			c.env.DID,
			handle,
		).catch(() => null);
		if (cookie) response.headers.append("Set-Cookie", cookie);
	}
	return response;
}

/**
 * Refresh a session
 */
export async function refreshSession(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const authHeader = c.req.header("Authorization");
	if (!authHeader?.startsWith("Bearer ")) {
		return c.json(
			{
				error: "AuthenticationRequired",
				message: "Refresh token required",
			},
			401,
		);
	}
	const token = authHeader.slice(7);
	const serviceDid = `did:web:${c.env.PDS_HOSTNAME}`;
	try {
		const payload = await verifyRefreshToken(
			token,
			c.env.JWT_SECRET,
			serviceDid,
		);
		if (payload.sub !== c.env.DID || !payload.jti) {
			return c.json(
				{ error: "InvalidToken", message: "Invalid refresh token" },
				400,
			);
		}
		const sid = payload.sid as string;
		// Atomic consume: exactly one refresh wins per token. A replay
		// (or a concurrent second refresh) revokes the whole login
		// family, since a presented-twice refresh token is either
		// stolen or the client state is corrupt.
		const consumed = await accountDO
			.account()
			.consumeRefreshToken(payload.jti, sid);
		if (!consumed) {
			await accountDO.account().revokeSessionFamily(sid);
			return c.json(
				{ error: "InvalidToken", message: "Invalid refresh token" },
				400,
			);
		}
		const appPasswordName =
			(await accountDO.account().getSessionAppPasswordName(sid)) ?? undefined;
		// Scope is re-read from the stored app password so refresh can
		// never widen it beyond what was granted at creation.
		const scope = appPasswordName
			? ((await accountDO.account().getAppPasswordScope(appPasswordName)) ??
				undefined)
			: undefined;
		const { accessJwt, refreshJwt } = await issueSession(c, accountDO, {
			appPassword: payload.apf === true,
			appPasswordName,
			sid,
			scope,
		});
		const storedEmail = await accountDO.account().getEmail();
		const email = storedEmail || c.env.EMAIL;
		const status = await accountDO.repo().getAccountStatus();
		return c.json({
			accessJwt,
			refreshJwt,
			handle: await getHandle(c.env, accountDO),
			did: c.env.DID,
			...(email ? { email } : {}),
			emailConfirmed: true,
			active: status.active,
			...(status.active ? {} : { status: status.status ?? "deactivated" }),
		});
	} catch (err) {
		if (err instanceof TokenExpiredError) {
			return c.json(
				{ error: "ExpiredToken", message: "Token has expired" },
				400,
			);
		}
		return c.json(
			{ error: "InvalidToken", message: "Invalid refresh token" },
			400,
		);
	}
}

/**
 * Get current session info
 */
export async function getSession(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const authHeader = c.req.header("Authorization");
	if (!authHeader) {
		return c.json(
			{
				error: "AuthenticationRequired",
				message: "Access token required",
			},
			401,
		);
	}
	const buildResponse = async () => {
		const storedEmail = await accountDO.account().getEmail();
		const email = storedEmail || c.env.EMAIL;
		const status = await accountDO.repo().getAccountStatus();
		return c.json({
			handle: await getHandle(c.env, accountDO),
			did: c.env.DID,
			...(email ? { email } : {}),
			emailConfirmed: true,
			active: status.active,
			...(status.active ? {} : { status: status.status ?? "deactivated" }),
		});
	};

	if (authHeader.startsWith("DPoP ")) {
		const provider = getProvider(c.env);
		const tokenData = await provider.verifyAccessToken(c.req.raw);
		if (!tokenData || tokenData.sub !== c.env.DID) {
			return c.json(
				{ error: "InvalidToken", message: "Invalid access token" },
				401,
				{
					"WWW-Authenticate":
						'DPoP error="invalid_token", error_description="Invalid access token"',
				},
			);
		}
		return buildResponse();
	}
	if (!authHeader.startsWith("Bearer ")) {
		return c.json(
			{
				error: "AuthenticationRequired",
				message: "Access token required",
			},
			401,
		);
	}
	const token = authHeader.slice(7);
	if (token === c.env.AUTH_TOKEN) return buildResponse();
	try {
		const payload = await verifyAccessToken(
			token,
			c.env.JWT_SECRET,
			`did:web:${c.env.PDS_HOSTNAME}`,
		);
		if (payload.sub !== c.env.DID || !(await isSessionLive(c.env, payload))) {
			return c.json(
				{ error: "InvalidToken", message: "Invalid access token" },
				401,
			);
		}
		return buildResponse();
	} catch (err) {
		if (err instanceof TokenExpiredError) {
			return c.json(
				{ error: "ExpiredToken", message: "Token has expired" },
				400,
			);
		}
		return c.json(
			{ error: "InvalidToken", message: "Invalid access token" },
			401,
		);
	}
}

/**
 * Delete current session (logout): revoke the whole login family so
 * both the access and refresh tokens stop working immediately.
 * Accepts either token of the pair.
 */
export async function deleteSession(
	c: Context<AppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const authHeader = c.req.header("Authorization");
	if (authHeader?.startsWith("Bearer ")) {
		const token = authHeader.slice(7);
		const serviceDid = `did:web:${c.env.PDS_HOSTNAME}`;
		for (const verify of [verifyRefreshToken, verifyAccessToken]) {
			try {
				const payload = await verify(token, c.env.JWT_SECRET, serviceDid);
				if (payload.sub === c.env.DID && typeof payload.sid === "string") {
					await accountDO.account().revokeSessionFamily(payload.sid);
				}
				break;
			} catch {
				// Try the other token type; an unverifiable token has
				// nothing to revoke and logout still succeeds.
			}
		}
	}
	const response = c.json({});
	const cookie = await revokeWebSession(c.env, c.req.raw, c.env.DID).catch(
		() => null,
	);
	if (cookie) response.headers.append("Set-Cookie", cookie);
	return response;
}

/**
 * Get account status - used for migration checks and progress tracking
 */
export async function checkAccountStatus(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "status", "read", {
		allowAppPassword: true,
	});
	if (scopeError) return scopeError;
	try {
		// Check if repo exists and get activation state
		const status = await accountDO.repo().getStatus();
		const active = await accountDO.repo().getActive();

		// Get counts for migration progress tracking
		const [repoBlocks, indexedRecords, expectedBlobs, importedBlobs] =
			await Promise.all([
				accountDO.repo().countBlocks(),
				accountDO.repo().countRecords(),
				accountDO.repo().countExpectedBlobs(),
				accountDO.repo().countImportedBlobs(),
			]);

		// Account is considered "activated" if it's currently active OR has content
		const activated = active || indexedRecords > 0;

		return c.json({
			activated,
			active,
			validDid: true,
			repoCommit: status.head,
			repoRev: status.rev,
			repoBlocks,
			indexedRecords,
			privateStateValues: 0,
			expectedBlobs,
			importedBlobs,
		});
	} catch (err) {
		// If repo doesn't exist yet, return empty status
		return c.json({
			activated: false,
			active: false,
			validDid: true,
			repoCommit: null,
			repoRev: null,
			repoBlocks: 0,
			indexedRecords: 0,
			privateStateValues: 0,
			expectedBlobs: 0,
			importedBlobs: 0,
		});
	}
}

/**
 * Get a service auth token for communicating with external services.
 * Used by clients to get JWTs for services like video.bsky.app.
 */
export async function getServiceAuth(
	c: Context<AuthedAppEnv>,
): Promise<Response> {
	const aud = c.req.query("aud");
	const lxm = c.req.query("lxm");

	if (!aud || !isDid(aud.split("#")[0]!)) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing or invalid required parameter: aud",
			},
			400,
		);
	}
	// lxm is mandatory: an unbound service JWT is a bearer credential
	// for every method the audience exposes.
	if (!lxm || !isNsid(lxm)) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing or invalid required parameter: lxm",
			},
			400,
		);
	}
	if (
		lxm.startsWith("com.atproto.server.") ||
		lxm.startsWith("com.atproto.identity.")
	) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "lxm must not be an account-management method",
			},
			400,
		);
	}
	// Official video clients request a service JWT addressed to this PDS
	// for uploadBlob (the "video upload" flow). Allow that one narrow
	// method for self-audience tokens: it is still lxm-bound to uploadBlob,
	// still MIME-allowlisted, and cannot be used for any other XRPC method.
	// Every other self-audience request remains refused so a low-scope
	// token cannot mint a fully-trusted self bearer credential.
	const audDid = aud.split("#")[0]!;
	const selfPdsDid = `did:web:${c.env.PDS_HOSTNAME}`;
	const isSelfAudience = audDid === selfPdsDid || audDid === c.env.DID;
	if (isSelfAudience && lxm !== "com.atproto.repo.uploadBlob") {
		return c.json(
			{
				error: "InvalidRequest",
				message: "aud must not be this PDS or the account itself",
			},
			400,
		);
	}
	// requireAuth verifies inbound service JWTs against the PDS service DID,
	// never the account DID; normalize an account-addressed self-audience
	// upload token to the PDS audience so it is accepted on callback.
	const tokenAud = isSelfAudience ? selfPdsDid : audDid;
	// OAuth tokens may only mint service JWTs for methods/audiences
	// their rpc: scope already grants. Session/static/app-password
	// credentials are legacy full-trust and pass.
	if (c.get("auth").method === "oauth" || isScopedAppPassword(c)) {
		const scopeError = requireScope(c, (perms) =>
			perms.assertRpc({ lxm, aud }),
		);
		if (scopeError) return scopeError;
	}
	if (c.get("auth").method === "service") {
		return c.json(
			{
				error: "InsufficientScope",
				message: "Service tokens can't mint service tokens",
			},
			403,
		);
	}

	const keypair = await getSigningKeypair(c.env.SIGNING_KEY);
	const token = await createServiceJwt({
		iss: c.env.DID,
		aud: tokenAud,
		lxm,
		keypair,
	});

	return c.json({ token });
}

/**
 * Activate account - enables writes and firehose events
 */
export async function activateAccount(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "status", "manage", {
		allowAppPassword: true,
	});
	if (scopeError) return scopeError;
	try {
		await accountDO.repo().activateAccount();
		if (c.env.MULTI_TENANT === "true") {
			// Activation completes an inbound migration: drop the
			// pending flag so later requests stop forcing inactive.
			const { resolveTenantAny, updateTenantConfig } =
				await import("../tenant-admin");
			const tenant = await resolveTenantAny(c.env, c.env.DID).catch(() => null);
			if (tenant?.config.migrationPending) {
				const { migrationPending: _done, ...config } = tenant.config;
				await updateTenantConfig(
					c.env,
					tenant.did,
					tenant.handle,
					config as Record<string, unknown>,
					true,
				);
			}
		}
		return c.json({ success: true });
	} catch (err) {
		const message = err instanceof Error ? err.message : "";
		if (message.includes("AccountTakenDown")) {
			return c.json(
				{
					error: "AccountTakenDown",
					message: "Account has been taken down by the operator",
				},
				403,
			);
		}
		console.error("activateAccount failed:", err);
		return c.json(
			{ error: "InternalServerError", message: "Internal server error" },
			500,
		);
	}
}

/**
 * Deactivate account - disables writes while keeping reads available
 */
export async function deactivateAccount(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "status", "manage", {
		allowAppPassword: true,
	});
	if (scopeError) return scopeError;
	try {
		await accountDO.repo().deactivateAccount();
		return c.json({ success: true });
	} catch (err) {
		console.error("deactivateAccount failed:", err);
		return c.json(
			{ error: "InternalServerError", message: "Internal server error" },
			500,
		);
	}
}

/**
 * Request a token to update the account email.
 * Single-user PDS: no token needed, always returns tokenRequired: false.
 */
export async function requestEmailUpdate(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "email", "manage", {
		allowAppPassword: true,
	});
	if (scopeError) return scopeError;
	if (!emailProviderConfigured(c.env)) {
		return c.json({ tokenRequired: false });
	}
	const body = await c.req
		.json<{ email?: unknown }>()
		.catch(() => ({}) as { email?: unknown });
	const requested =
		typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
	const current = (await accountDO.account().getEmail()) ?? c.env.EMAIL ?? null;
	const email = requested || current?.trim().toLowerCase() || "";
	if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "A valid email address is required",
			},
			400,
		);
	}
	const token = generateEmailToken();
	await accountDO
		.account()
		.putEmailToken(
			await hashEmailToken(token),
			"confirm_email",
			c.env.DID,
			email,
			Date.now() + 30 * 60 * 1000,
		);
	const appUrl = c.env.APP_URL ?? `https://${c.env.PDS_HOSTNAME}`;
	const link = `${appUrl}/account/confirm-email?email=${encodeURIComponent(email)}&token=${encodeURIComponent(token)}`;
	await sendBrandedEmail(
		c.env,
		email,
		"Confirm your email address",
		`Use this link or code to confirm ${email} for your Cirrus account.\n\n${link}\n\nCode: ${token}\n\nThis link expires in 30 minutes. If you did not request this, you can ignore this email.`,
		{
			kicker: "Email verification",
			cta: { label: "Confirm email", url: link },
		},
	);
	return c.json({ tokenRequired: true });
}

/**
 * Request email confirmation.
 * Single-user PDS: email is always confirmed, nothing to do.
 */
export async function requestEmailConfirmation(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "email", "manage", {
		allowAppPassword: true,
	});
	if (scopeError) return scopeError;
	if (!emailProviderConfigured(c.env)) return c.json({});
	const email = (await accountDO.account().getEmail()) ?? c.env.EMAIL ?? null;
	if (!email) {
		return c.json(
			{ error: "InvalidRequest", message: "Account has no email address" },
			400,
		);
	}
	const token = generateEmailToken();
	await accountDO
		.account()
		.putEmailToken(
			await hashEmailToken(token),
			"confirm_email",
			c.env.DID,
			email.toLowerCase(),
			Date.now() + 30 * 60 * 1000,
		);
	const appUrl = c.env.APP_URL ?? `https://${c.env.PDS_HOSTNAME}`;
	const link = `${appUrl}/account/confirm-email?email=${encodeURIComponent(email)}&token=${encodeURIComponent(token)}`;
	await sendBrandedEmail(
		c.env,
		email,
		"Confirm your email address",
		`Confirm ${email} for your Cirrus account with this link or code.\n\n${link}\n\nCode: ${token}\n\nThis link expires in 30 minutes.`,
		{
			kicker: "Email verification",
			cta: { label: "Confirm email", url: link },
		},
	);
	return c.json({});
}

/**
 * Update the account email address
 */
export async function updateEmail(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "email", "manage", {
		allowAppPassword: true,
	});
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ email?: unknown; token?: unknown }>()
		.catch(() => ({}) as { email?: unknown; token?: unknown });

	if (
		typeof body.email !== "string" ||
		!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(body.email)
	) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "A valid email address is required",
			},
			400,
		);
	}

	const email = body.email.toLowerCase();
	if (emailProviderConfigured(c.env) || typeof body.token === "string") {
		if (typeof body.token !== "string" || body.token.length === 0) {
			return c.json(
				{
					error: "InvalidRequest",
					message: "Email confirmation token is required",
				},
				400,
			);
		}
		const consumed = await accountDO
			.account()
			.consumeEmailToken(
				await hashEmailToken(normalizeUserCode(body.token)),
				"confirm_email",
			);
		if (
			!consumed ||
			consumed.did !== c.env.DID ||
			consumed.email.toLowerCase() !== email
		) {
			return c.json(
				{
					error: "InvalidToken",
					message: "Email confirmation token is invalid or expired",
				},
				400,
			);
		}
		await accountDO.account().setAccountSettings({ emailConfirmed: true });
	}
	await accountDO.account().setEmail(email);
	if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
		// Keep the directory login-by-email index in sync.
		await c.env.TENANTS.get(c.env.TENANTS.idFromName("directory"))
			.setAccountEmail(c.env.DID, email)
			.catch((err) => console.error("Directory email sync failed:", err));
	}
	return c.json({});
}

/**
 * Reset migration state - clears imported repo and blob tracking.
 * Only works on deactivated accounts.
 */
export async function resetMigration(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "repo", "manage");
	if (scopeError) return scopeError;
	try {
		const result = await accountDO.repo().resetMigration();
		return c.json(result);
	} catch (err) {
		const message = err instanceof Error ? err.message : "Unknown error";

		// Check for specific error types
		if (message.includes("AccountActive")) {
			return c.json(
				{
					error: "AccountActive",
					message:
						"Cannot reset migration on an active account. Deactivate first.",
				},
				400,
			);
		}

		console.error("resetMigration failed:", err);
		return c.json(
			{ error: "InternalServerError", message: "Internal server error" },
			500,
		);
	}
}

/**
 * Create an app password.
 * com.atproto.server.createAppPassword
 */
export async function createAppPassword(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireFullSession(c);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ name?: unknown; scope?: unknown }>()
		.catch(() => ({}) as { name?: unknown; scope?: unknown });

	if (typeof body.name !== "string" || body.name.trim().length === 0) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required field: name",
			},
			400,
		);
	}

	const name = body.name.trim();

	// Check for duplicate names
	const existing = await accountDO.account().listAppPasswords();
	if (existing.some((p) => p.name === name)) {
		return c.json(
			{
				error: "DuplicateName",
				message: `App password with name "${name}" already exists`,
			},
			400,
		);
	}

	// Optional granular scope (OAuth scope syntax). Absent = legacy
	// full-trust app password, compatible with existing clients.
	let scope: string | null = null;
	if (body.scope !== undefined && body.scope !== null && body.scope !== "") {
		if (typeof body.scope !== "string") {
			return c.json(
				{ error: "InvalidRequest", message: "scope must be a string" },
				400,
			);
		}
		try {
			parseScope(body.scope, {
				allowSpaceScopes: isSpacesEnabled(c.env),
			});
		} catch (err) {
			return c.json(
				{
					error: "InvalidRequest",
					message:
						err instanceof ScopeParseError ? err.message : "Invalid scope",
				},
				400,
			);
		}
		scope = body.scope.trim().split(/\s+/).join(" ");
	}

	const password = generateAppPassword();
	const passwordHash = await hashPassword(password);

	await accountDO.account().saveAppPassword(name, passwordHash, scope);

	return c.json({
		name,
		password,
		createdAt: new Date().toISOString(),
		scope,
	});
}

/**
 * List app passwords (names and dates, never the passwords themselves).
 * com.atproto.server.listAppPasswords
 */
export async function listAppPasswords(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireFullSession(c);
	if (scopeError) return scopeError;
	const passwords = await accountDO.account().listAppPasswords();
	return c.json({
		passwords: passwords.map((p) => ({
			name: p.name,
			createdAt: p.createdAt,
			scope: p.scope,
		})),
	});
}

/**
 * List invite codes for the account.
 * com.atproto.server.getAccountInviteCodes
 *
 * Cirrus is single-user with `inviteCodeRequired: false` in describeServer,
 * so there are no invite codes to list.
 */
export async function getAccountInviteCodes(
	c: Context<AuthedAppEnv>,
): Promise<Response> {
	const scopeError = requireAccountScope(c, "status", "read", {
		allowAppPassword: true,
	});
	if (scopeError) return scopeError;
	return c.json({ codes: [] });
}

/**
 * Revoke an app password by name.
 * com.atproto.server.revokeAppPassword
 */
export async function revokeAppPassword(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireFullSession(c);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ name?: unknown }>()
		.catch(() => ({}) as { name?: unknown });

	if (typeof body.name !== "string" || !body.name) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required field: name",
			},
			400,
		);
	}

	const deleted = await accountDO.account().deleteAppPassword(body.name);
	if (deleted) {
		// Sessions minted with this app password die with it.
		await accountDO.account().revokeAppPasswordSessions(body.name);
	}
	if (!deleted) {
		return c.json(
			{
				error: "InvalidRequest",
				message: `App password "${body.name}" not found`,
			},
			400,
		);
	}

	return c.json({});
}

/**
 * TOTP two-factor management (non-standard endpoints; the reference PDS
 * uses email codes with the same authFactorToken login field).
 * All require a full password session — a leaked app password or OAuth
 * token must not be able to weaken or re-enroll the second factor.
 */
export async function setupTotp(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireFullSession(c);
	if (scopeError) return scopeError;
	const state = await accountDO.account().getTotpState();
	if (state.enabled) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "TOTP is already enabled; disable it before re-enrolling",
			},
			400,
		);
	}
	const secret = generateTotpSecret();
	const sealed = await sealTenantData(
		totpSealKey(c),
		secret,
		`${c.env.DID}:totp`,
	);
	await accountDO.account().setPendingTotp(sealed);
	const handle = await getHandle(c.env, accountDO);
	return c.json({
		secret,
		otpauthUri: totpUri(secret, handle, c.env.PDS_HOSTNAME),
	});
}

export async function enableTotp(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireFullSession(c);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ code?: unknown }>()
		.catch(() => ({}) as { code?: unknown });
	const state = await accountDO.account().getTotpState();
	if (state.enabled) {
		return c.json(
			{ error: "InvalidRequest", message: "TOTP is already enabled" },
			400,
		);
	}
	if (
		!state.pendingSecretEncrypted ||
		!state.pendingExpiresAt ||
		state.pendingExpiresAt < Date.now()
	) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "No pending TOTP enrollment; call setupTotp first",
			},
			400,
		);
	}
	const secret = await openTenantData(
		totpSealKey(c),
		state.pendingSecretEncrypted,
		`${c.env.DID}:totp`,
	).catch(() => null);
	const step =
		secret && typeof body.code === "string"
			? await verifyTotpCode(secret, body.code)
			: null;
	if (step === null) {
		return c.json(
			{
				error: "InvalidAuthFactorToken",
				message: "Invalid two-factor authentication code",
			},
			401,
		);
	}
	const backupCodes = generateBackupCodes();
	const hashes = await Promise.all(backupCodes.map(hashBackupCode));
	await accountDO.account().enableTotp(step, hashes);
	// Backup codes are shown exactly once; only hashes are stored.
	return c.json({ enabled: true, backupCodes });
}

export async function disableTotp(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireFullSession(c);
	if (scopeError) return scopeError;
	const body = await c.req
		.json<{ password?: unknown; code?: unknown }>()
		.catch(() => ({}) as { password?: unknown; code?: unknown });
	const storedPasswordHash = await accountDO.account().getPasswordHash();
	const passwordHash = storedPasswordHash ?? c.env.PASSWORD_HASH;
	if (
		typeof body.password !== "string" ||
		!(await verifyPassword(body.password, passwordHash))
	) {
		return c.json(
			{ error: "AuthenticationRequired", message: "Invalid password" },
			401,
		);
	}
	const state = await accountDO.account().getTotpState();
	if (state.enabled) {
		const factor = await verifyTotpFactor(
			c,
			accountDO,
			typeof body.code === "string" ? body.code : undefined,
		);
		if (!factor.ok) {
			return c.json(
				{
					error: factor.error,
					message: "A valid two-factor code is required to disable TOTP",
				},
				401,
			);
		}
	}
	await accountDO.account().clearTotp();
	return c.json({ enabled: false });
}

export async function getTotpStatus(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const scopeError = requireFullSession(c);
	if (scopeError) return scopeError;
	const state = await accountDO.account().getTotpState();
	return c.json({
		enabled: state.enabled,
		backupCodesRemaining: state.enabled
			? await accountDO.account().countBackupCodes()
			: 0,
	});
}
