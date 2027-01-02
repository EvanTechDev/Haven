/**
 * In-isolate fixed-window rate limiting, keyed by client IP + endpoint
 * bucket. Cloudflare Workers isolates are per-colo and ephemeral, so this
 * is a blunt abuse brake (credential stuffing, invite guessing, PAR/blob
 * flooding), not a precise quota: a distributed attacker gets one window
 * per isolate. It still raises the cost of the single-source attacks that
 * matter for a small multi-tenant PDS, with no extra bindings.
 *
 * Requests without a trustworthy client IP (local dev, tests — production
 * traffic always carries CF-Connecting-IP, set by Cloudflare and not
 * spoofable by the client) are not limited, so local tooling and the test
 * suite never trip the limiter.
 */

export interface RateLimitRule {
	/** Max requests per window. */
	limit: number;
	/** Window length in milliseconds. */
	windowMs: number;
}

export const RATE_LIMITS: Record<string, RateLimitRule> = {
	// Credential endpoints: tight enough to slow stuffing, loose enough
	// for a user fumbling their password / a client retrying.
	createSession: { limit: 30, windowMs: 5 * 60_000 },
	createAccount: { limit: 10, windowMs: 60 * 60_000 },
	adminCreate: { limit: 20, windowMs: 60 * 60_000 },
	oauthAuthorize: { limit: 60, windowMs: 5 * 60_000 },
	oauthToken: { limit: 120, windowMs: 5 * 60_000 },
	oauthPar: { limit: 60, windowMs: 5 * 60_000 },
	passkeyAuth: { limit: 30, windowMs: 5 * 60_000 },
	uploadBlob: { limit: 240, windowMs: 5 * 60_000 },
	space: { limit: 1200, windowMs: 5 * 60_000 },
	admin: { limit: 120, windowMs: 5 * 60_000 },
	requestPasswordReset: { limit: 10, windowMs: 5 * 60_000 },
	reserveKey: { limit: 30, windowMs: 5 * 60_000 },
	inviteCodes: { limit: 20, windowMs: 60 * 60_000 },
	importRepo: { limit: 10, windowMs: 60 * 60_000 },
	repoWrite: { limit: 600, windowMs: 5 * 60_000 },
	// Short XXXXX-XXXXX codes (~49.5 bits): verification attempts.
	codeVerify: { limit: 20, windowMs: 5 * 60_000 },
};

/** Map a request path to its rate-limit bucket, or null when unlimited. */
export function rateLimitBucket(path: string): string | null {
	if (path.endsWith("/com.atproto.server.createSession"))
		return "createSession";
	if (path.endsWith("/com.atproto.server.createAccount"))
		return "createAccount";
	if (
		path.endsWith("/com.atproto.server.resetPassword") ||
		path.endsWith("/com.atproto.server.confirmEmail") ||
		path.endsWith("/com.atproto.identity.signPlcOperation") ||
		path === "/account/reset-password" ||
		path === "/account/confirm-email"
	)
		return "codeVerify";
	if (path.endsWith("/com.atproto.server.requestPasswordReset"))
		return "requestPasswordReset";
	if (
		path.endsWith("/com.atproto.server.reserveSigningKey") ||
		path.endsWith("/com.atproto.server.reserveKemKey")
	)
		return "reserveKey";
	if (
		path.endsWith("/com.atproto.server.createInviteCode") ||
		path.endsWith("/com.atproto.server.createInviteCodes")
	)
		return "inviteCodes";
	if (path.endsWith("/com.atproto.repo.importRepo")) return "importRepo";
	if (
		path.endsWith("/com.atproto.repo.createRecord") ||
		path.endsWith("/com.atproto.repo.putRecord") ||
		path.endsWith("/com.atproto.repo.deleteRecord") ||
		path.endsWith("/com.atproto.repo.applyWrites")
	)
		return "repoWrite";
	if (
		path === "/admin/accounts/create" ||
		path === "/admin/accounts/migrate"
	)
		return "adminCreate";
	if (
		path.startsWith("/admin/") ||
		path.startsWith("/xrpc/com.atproto.admin.") ||
		path.startsWith("/xrpc/internal.pds.")
	)
		return "admin";
	if (path === "/oauth/authorize") return "oauthAuthorize";
	if (path === "/oauth/token") return "oauthToken";
	if (path === "/oauth/par") return "oauthPar";
	if (path === "/oauth/passkey-auth" || path.startsWith("/passkey/"))
		return "passkeyAuth";
	if (path.endsWith("/com.atproto.repo.uploadBlob")) return "uploadBlob";
	if (
		path.startsWith("/xrpc/com.atproto.space.") ||
		path.startsWith("/xrpc/com.atproto.memberspace.")
	) {
		return "space";
	}
	return null;
}

interface Window {
	count: number;
	resetAt: number;
}

const windows = new Map<string, Window>();
const MAX_TRACKED_KEYS = 10_000;

export interface RateLimitDecision {
	allowed: boolean;
	/** Seconds until the window resets (for Retry-After). */
	retryAfterSeconds: number;
}

/**
 * Record one request against `bucket` for `ip` and decide whether it may
 * proceed. `now` is injectable for tests.
 */
export function checkRateLimit(
	bucket: string,
	ip: string | null,
	now: number = Date.now(),
): RateLimitDecision {
	const rule = RATE_LIMITS[bucket];
	if (!rule || !ip) return { allowed: true, retryAfterSeconds: 0 };
	const key = `${bucket}:${ip}`;
	let window = windows.get(key);
	if (!window || now >= window.resetAt) {
		if (windows.size >= MAX_TRACKED_KEYS) {
			// Bound memory: drop expired windows, then oldest if still full.
			for (const [k, w] of windows) {
				if (now >= w.resetAt) windows.delete(k);
			}
			while (windows.size >= MAX_TRACKED_KEYS) {
				const oldest = windows.keys().next().value;
				if (oldest === undefined) break;
				windows.delete(oldest);
			}
		}
		window = { count: 0, resetAt: now + rule.windowMs };
		windows.set(key, window);
	}
	window.count++;
	if (window.count > rule.limit) {
		return {
			allowed: false,
			retryAfterSeconds: Math.max(1, Math.ceil((window.resetAt - now) / 1000)),
		};
	}
	return { allowed: true, retryAfterSeconds: 0 };
}

/** Test hook: forget all windows. */
export function resetRateLimits(): void {
	windows.clear();
}
