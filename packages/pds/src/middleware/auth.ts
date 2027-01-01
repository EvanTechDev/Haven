import type { Context, Next } from "hono";
import {
	ScopeMissingError,
	type ScopePermissionsTransition,
	permissionsFor,
} from "@getcirrus/oauth-provider";
import { verifyServiceJwt } from "../service-auth";
import { verifyAccessToken, TokenExpiredError } from "../session";
import { getProvider } from "../oauth";
import type { PDSEnv } from "../types";
import type { AccountDurableObject } from "../account-do";

export interface AuthInfo {
	did: string;
	scope: string;
	/** How the request authenticated */
	method: "static" | "session" | "app-password" | "service" | "oauth";
}

export type AuthVariables = {
	auth: AuthInfo;
};

/**
 * Legacy scope value produced by non-OAuth auth paths — session JWTs from
 * `createSession` (app-password flow), service JWTs from external services,
 * and the static `AUTH_TOKEN`. These predate the granular permission spec
 * and represent fully-trusted callers, so scope checks short-circuit to
 * allow.
 *
 * `com.atproto.refresh` is intentionally NOT in this set: refresh tokens
 * should never reach a resource handler (only `/oauth/token` and
 * `/com.atproto.server.refreshSession` accept them, both with their own
 * verifiers). If one ever leaks here, fail closed.
 */
const LEGACY_FULL_TRUST_SCOPES = new Set(["com.atproto.access"]);

/**
 * Build a scope checker pre-bound to the request's auth context. Returns a
 * function that accepts a `(perms) => void` callback (typically calling
 * `assertRepo` / `assertRpc` etc.) and returns a 403 Response on failure
 * or null on success. The underlying ScopePermissionsTransition is built
 * once and reused, so loops (e.g. applyWrites) don't pay re-parse cost.
 *
 * Returns null when the request was authenticated by a legacy fully-trusted
 * path (session JWT, static AUTH_TOKEN, service JWT) so callers can skip
 * scope checks entirely.
 */
export function buildScopeChecker(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
):
	| ((check: (perms: ScopePermissionsTransition) => void) => Response | null)
	| null {
	const auth = c.get("auth");
	if (!auth?.scope) return null;
	if (LEGACY_FULL_TRUST_SCOPES.has(auth.scope)) return null;
	const perms = permissionsFor(auth.scope);
	return (check) => {
		try {
			check(perms);
			return null;
		} catch (err) {
			if (err instanceof ScopeMissingError) {
				return c.json(
					{
						error: "InsufficientScope",
						message: `Missing required scope: ${err.scope}`,
					},
					403,
				);
			}
			throw err;
		}
	};
}

/**
 * Run a scope check against the authenticated request's token. Returns a 403
 * Response when the scope is missing, or null when the check passes.
 *
 * Use inside an XRPC handler after data-driven values (collection name, MIME
 * type, etc.) become available from the request body. For loops, prefer
 * {@link buildScopeChecker} which hoists the parse out of the hot path.
 */
export function requireScope(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
	check: (perms: ScopePermissionsTransition) => void,
): Response | null {
	const checker = buildScopeChecker(c);
	if (!checker) return null;
	return checker(check);
}

/**
 * Require credentials allowed to change the account's identity, such as
 * signing PLC operations: the static AUTH_TOKEN, a password session, or an
 * OAuth token granted `identity:*`. App passwords and service JWTs are
 * refused. Returns a 403 Response, or null when allowed.
 */
export function requireIdentityControl(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
): Response | null {
	const auth = c.get("auth");
	switch (auth?.method) {
		case "static":
		case "session":
			return null;
		case "oauth":
			return requireScope(c, (perms) => perms.assertIdentity({ attr: "*" }));
		default:
			return c.json(
				{
					error: "InsufficientScope",
					message:
						auth?.method === "app-password"
							? "App passwords can't change your identity. Sign in with your account password."
							: "These credentials can't change your identity.",
				},
				403,
			);
	}
}

/**
 * The Worker registers its account-DO getter here (same pattern as
 * oauth.ts) so session verification can check the server-side session
 * record for revocation. Without a getter (unit contexts that never
 * registered one) session JWTs fail closed.
 */
let accountDOGetter:
	((env: PDSEnv) => DurableObjectStub<AccountDurableObject>) | null = null;

export function setAuthAccountDOGetter(
	getter: (env: PDSEnv) => DurableObjectStub<AccountDurableObject>,
): void {
	accountDOGetter = getter;
}

/** True when the session JWT's jti/sid pair is recorded and unrevoked. */
export async function isSessionLive(
	env: PDSEnv,
	payload: { jti?: string; sid?: unknown },
	kind: "access" | "refresh" = "access",
): Promise<boolean> {
	if (!accountDOGetter || !payload.jti || typeof payload.sid !== "string") {
		return false;
	}
	try {
		return await accountDOGetter(env)
			.account()
			.isSessionTokenLive(payload.jti, payload.sid, kind);
	} catch {
		return false;
	}
}

function forbidden(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
	message: string,
): Response {
	return c.json({ error: "InsufficientScope", message }, 403);
}

/**
 * Account-management scope gate. Static/session credentials pass; OAuth
 * tokens must carry the named `account:<attr>` permission (transition
 * scopes deliberately do not cover account permissions); app-password
 * and service credentials pass only where `allowAppPassword` is set —
 * credential-management endpoints (app passwords, passkeys, deletion)
 * refuse them outright so a leaked app password cannot mint or revoke
 * other credentials.
 */
/** True for an app-password session carrying a granular scope. */
export function isScopedAppPassword(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
): boolean {
	const auth = c.get("auth");
	return (
		auth?.method === "app-password" &&
		!!auth.scope &&
		!LEGACY_FULL_TRUST_SCOPES.has(auth.scope)
	);
}

export function requireAccountScope(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
	attr: "email" | "repo" | "status",
	action: "read" | "manage",
	options: { allowAppPassword?: boolean } = {},
): Response | null {
	const auth = c.get("auth");
	switch (auth?.method) {
		case "static":
		case "session":
			return null;
		case "app-password":
			if (!options.allowAppPassword) {
				return forbidden(
					c,
					"App passwords can't manage account credentials. Sign in with your account password.",
				);
			}
			// A scoped app password must also carry the account scope;
			// legacy (unscoped) app passwords keep full trust here.
			return isScopedAppPassword(c)
				? requireScope(c, (perms) => perms.assertAccount({ attr, action }))
				: null;
		case "oauth":
			return requireScope(c, (perms) => perms.assertAccount({ attr, action }));
		default:
			return forbidden(c, "These credentials can't manage the account.");
	}
}

/**
 * Full-trust session gate for credential management with no granular
 * scope equivalent (app passwords, passkeys, account deletion): only
 * the static operator token or a password session. OAuth tokens —
 * however broad their scope — cannot mint persistent credentials.
 */
export function requireFullSession(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
): Response | null {
	const auth = c.get("auth");
	if (auth?.method === "static" || auth?.method === "session") return null;
	return forbidden(
		c,
		auth?.method === "app-password"
			? "App passwords can't manage account credentials. Sign in with your account password."
			: "Sign in with your account password to manage account credentials.",
	);
}

/**
 * Identity-attribute gate: static/session pass, OAuth needs
 * `identity:<attr>` (or `identity:*`), service JWTs never pass.
 * App passwords pass only for the handle attribute, matching the
 * reference PDS; PLC-signing surfaces use requireIdentityControl.
 */
export function requireIdentityAttr(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
	attr: "handle" | "*",
): Response | null {
	const auth = c.get("auth");
	switch (auth?.method) {
		case "static":
		case "session":
			return null;
		case "app-password":
			if (attr !== "handle") {
				return forbidden(
					c,
					"App passwords can't change your identity. Sign in with your account password.",
				);
			}
			return isScopedAppPassword(c)
				? requireScope(c, (perms) => perms.assertIdentity({ attr }))
				: null;
		case "oauth":
			return requireScope(c, (perms) => perms.assertIdentity({ attr }));
		default:
			return forbidden(c, "These credentials can't change your identity.");
	}
}

export async function requireAuth(
	c: Context<{ Bindings: PDSEnv; Variables: AuthVariables }>,
	next: Next,
): Promise<Response | void> {
	const auth = c.req.header("Authorization");

	if (!auth) {
		return c.json(
			{
				error: "AuthMissing",
				message: "Authorization header required",
			},
			401,
		);
	}

	// Handle DPoP-bound OAuth tokens
	if (auth.startsWith("DPoP ")) {
		const provider = getProvider(c.env);

		// Verify OAuth access token with DPoP proof
		const tokenData = await provider.verifyAccessToken(c.req.raw);
		if (!tokenData) {
			return c.json(
				{
					error: "AuthenticationRequired",
					message: "Invalid OAuth access token",
				},
				401,
				{
					"WWW-Authenticate":
						'DPoP error="invalid_token", error_description="Invalid access token"',
				},
			);
		}

		c.set("auth", {
			did: tokenData.sub,
			scope: tokenData.scope,
			method: "oauth",
		});
		return next();
	}

	// Handle Bearer tokens (session JWTs, static token, service JWTs)
	if (!auth.startsWith("Bearer ")) {
		return c.json(
			{
				error: "AuthMissing",
				message: "Invalid authorization scheme",
			},
			401,
		);
	}

	const token = auth.slice(7);

	// Try static token first (backwards compatibility). The static token is a
	// shared operator secret; requireScope() treats `com.atproto.access` as a
	// fully-trusted legacy scope, so this carries the same broad authority.
	if (token === c.env.AUTH_TOKEN) {
		c.set("auth", {
			did: c.env.DID,
			scope: "com.atproto.access",
			method: "static",
		});
		return next();
	}

	const serviceDid = `did:web:${c.env.PDS_HOSTNAME}`;

	// Try session JWT verification (HS256, signed with JWT_SECRET)
	// Used by Bluesky app for normal operations (posts, likes, etc.)
	try {
		const payload = await verifyAccessToken(
			token,
			c.env.JWT_SECRET,
			serviceDid,
		);

		// Verify subject matches our DID
		if (payload.sub !== c.env.DID) {
			return c.json(
				{
					error: "AuthenticationRequired",
					message: "Invalid access token",
				},
				401,
			);
		}

		if (!(await isSessionLive(c.env, payload))) {
			return c.json(
				{
					error: "AuthenticationRequired",
					message: "Session has been revoked",
				},
				401,
			);
		}

		// Store auth info in context for downstream use
		c.set("auth", {
			did: payload.sub,
			scope: payload.scope as string,
			method: payload.apf === true ? "app-password" : "session",
		});
		return next();
	} catch (err) {
		// Match official PDS: expired tokens return 400 with 'ExpiredToken'
		// This is required for clients to trigger automatic token refresh
		if (err instanceof TokenExpiredError) {
			return c.json(
				{
					error: "ExpiredToken",
					message: err.message,
				},
				400,
			);
		}
		// Session JWT verification failed for other reasons, try service JWT
	}

	// Try service JWT verification (ES256K, signed with our signing key)
	// Used by external services (like video.bsky.app) calling back to our PDS
	try {
		const payload = await verifyServiceJwt(
			token,
			c.env.SIGNING_KEY,
			serviceDid, // audience should be our PDS
			c.env.DID, // issuer should be the user's DID
		);

		// Service JWTs must carry an `lxm` claim binding them to a single
		// XRPC method; an unbound token could be replayed against any
		// method, including account management. Enforce it against the
		// actual request path.
		if (!payload.lxm) {
			return c.json(
				{
					error: "AuthenticationRequired",
					message: "Service JWT is not bound to a method",
				},
				401,
			);
		}
		{
			const xrpcPrefix = "/xrpc/";
			const path = new URL(c.req.url).pathname;
			if (!path.startsWith(xrpcPrefix)) {
				return c.json(
					{
						error: "AuthenticationRequired",
						message: "Service JWT used outside an XRPC method call",
					},
					401,
				);
			}
			// Strip a single optional trailing slash and reject double-slash
			// or empty segments — keeps the comparison robust against URL
			// normalisation quirks without admitting path-traversal cousins.
			const rest = path.slice(xrpcPrefix.length);
			const requestedLxm = rest.endsWith("/") ? rest.slice(0, -1) : rest;
			if (
				!requestedLxm ||
				requestedLxm.includes("/") ||
				requestedLxm !== payload.lxm
			) {
				return c.json(
					{
						error: "AuthenticationRequired",
						message: `Service JWT bound to ${payload.lxm}, not ${requestedLxm}`,
					},
					401,
				);
			}
		}

		// Store auth info in context. Service JWTs that pass verification
		// represent a fully-authenticated caller bound to one method (above);
		// mark with the legacy `com.atproto.access` scope so requireScope()
		// short-circuits at the resource layer.
		c.set("auth", {
			did: payload.iss,
			scope: "com.atproto.access",
			method: "service",
		});
		return next();
	} catch {
		// Service JWT verification also failed
	}

	return c.json(
		{
			error: "AuthenticationRequired",
			message: "Invalid authentication token",
		},
		401,
	);
}
