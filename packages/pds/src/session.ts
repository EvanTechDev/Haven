import { SignJWT, jwtVerify, errors, type JWTPayload } from "jose";
import { verifyPasswordHash } from "./password";

/**
 * Error thrown when a JWT has expired.
 * Callers should return HTTP 400 with error code 'ExpiredToken'.
 */
export class TokenExpiredError extends Error {
	constructor(message = "Token has expired") {
		super(message);
		this.name = "TokenExpiredError";
	}
}

// Match official PDS: 120 minutes for session access tokens
const ACCESS_TOKEN_LIFETIME = "120m";
const REFRESH_TOKEN_LIFETIME = "90d";

/**
 * Create a secret key from string for HS256 signing
 */
function createSecretKey(secret: string): Uint8Array {
	return new TextEncoder().encode(secret);
}

export interface SessionTokenOptions {
	/** Session family id (`sid` claim); revoking it kills the whole login. */
	sessionId?: string;
	/** Token id (`jti` claim); recorded server-side for revocation. */
	jti?: string;
	/**
	 * Marks a session created with an app password. App passwords are a
	 * deprecated credential class; surfaces like atproto spaces refuse
	 * them. Carried as the `apf` claim on both token types so refresh
	 * preserves it. The public repo path ignores it.
	 */
	appPassword?: boolean;
	/**
	 * Granular OAuth-style scope for a scoped app password session.
	 * Carried as the access token's `scope` claim so the auth
	 * middleware's scope checks apply exactly as for OAuth tokens.
	 * Absent = legacy `com.atproto.access` full trust.
	 */
	scope?: string;
}

/**
 * Create an access token (short-lived, 2 hours)
 */
export async function createAccessToken(
	jwtSecret: string,
	userDid: string,
	serviceDid: string,
	options: SessionTokenOptions = {},
): Promise<string> {
	const secret = createSecretKey(jwtSecret);

	return new SignJWT({
		scope: options.scope ?? "com.atproto.access",
		...(options.appPassword ? { apf: true } : {}),
		...(options.sessionId ? { sid: options.sessionId } : {}),
	})
		.setJti(options.jti ?? crypto.randomUUID())
		.setProtectedHeader({ alg: "HS256", typ: "at+jwt" })
		.setIssuedAt()
		.setAudience(serviceDid)
		.setSubject(userDid)
		.setExpirationTime(ACCESS_TOKEN_LIFETIME)
		.sign(secret);
}

/**
 * Create a refresh token (long-lived, 90 days)
 */
export async function createRefreshToken(
	jwtSecret: string,
	userDid: string,
	serviceDid: string,
	options: SessionTokenOptions = {},
): Promise<string> {
	const secret = createSecretKey(jwtSecret);
	const jti = options.jti ?? crypto.randomUUID();

	return new SignJWT({
		scope: "com.atproto.refresh",
		...(options.appPassword ? { apf: true } : {}),
		...(options.sessionId ? { sid: options.sessionId } : {}),
	})
		.setProtectedHeader({ alg: "HS256", typ: "refresh+jwt" })
		.setIssuedAt()
		.setAudience(serviceDid)
		.setSubject(userDid)
		.setJti(jti)
		.setExpirationTime(REFRESH_TOKEN_LIFETIME)
		.sign(secret);
}

/**
 * Verify an access token and return the payload.
 * Throws TokenExpiredError if the token has expired.
 */
export async function verifyAccessToken(
	token: string,
	jwtSecret: string,
	serviceDid: string,
): Promise<JWTPayload> {
	const secret = createSecretKey(jwtSecret);

	let payload: JWTPayload;
	let protectedHeader: { typ?: string };

	try {
		const result = await jwtVerify(token, secret, {
			audience: serviceDid,
		});
		payload = result.payload;
		protectedHeader = result.protectedHeader;
	} catch (err) {
		if (err instanceof errors.JWTExpired) {
			throw new TokenExpiredError();
		}
		throw err;
	}

	// Check token type
	if (protectedHeader.typ !== "at+jwt") {
		throw new Error("Invalid token type");
	}

	// Check scope: legacy full-trust, or a granular app-password scope
	// which must still carry the base `atproto` scope.
	const scope = typeof payload.scope === "string" ? payload.scope : "";
	if (scope !== "com.atproto.access" && !scope.split(" ").includes("atproto")) {
		throw new Error("Invalid scope");
	}
	if (!payload.jti || typeof payload.sid !== "string") {
		// Pre-revocation tokens carry no server-side record; refuse them
		// so every live session is revocable. Clients re-login once.
		throw new Error("Missing token ID");
	}

	return payload;
}

/**
 * Verify a refresh token and return the payload.
 * Throws TokenExpiredError if the token has expired.
 */
export async function verifyRefreshToken(
	token: string,
	jwtSecret: string,
	serviceDid: string,
): Promise<JWTPayload> {
	const secret = createSecretKey(jwtSecret);

	let payload: JWTPayload;
	let protectedHeader: { typ?: string };

	try {
		const result = await jwtVerify(token, secret, {
			audience: serviceDid,
		});
		payload = result.payload;
		protectedHeader = result.protectedHeader;
	} catch (err) {
		if (err instanceof errors.JWTExpired) {
			throw new TokenExpiredError();
		}
		throw err;
	}

	// Check token type
	if (protectedHeader.typ !== "refresh+jwt") {
		throw new Error("Invalid token type");
	}

	// Check scope
	if (payload.scope !== "com.atproto.refresh") {
		throw new Error("Invalid scope");
	}

	// Require token ID
	if (!payload.jti || typeof payload.sid !== "string") {
		throw new Error("Missing token ID");
	}

	return payload;
}

/**
 * Verify a password against a stored hash (pre-hashed bcrypt, with
 * legacy raw-bcrypt fallback; see password.ts).
 */
export { verifyPasswordHash as verifyPassword };
