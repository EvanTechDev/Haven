/**
 * Browser sign-in sessions shared by the OAuth authorize page and
 * the self-service account portal.
 *
 * After a password (or passkey) sign-in the browser keeps a cookie
 * for 7 days listing up to {@link MAX_REMEMBERED_ACCOUNTS} opaque
 * session tokens, most recent first. Tokens are random 256-bit
 * values; only their SHA-256 hashes are stored (in the tenant
 * directory DO), so sessions are individually revocable and expire
 * server-side even if the cookie is replayed later.
 */

import type { PDSEnv } from "./types";
import { hashUserCode } from "./codes";

export const WEB_SESSION_COOKIE = "haven_session";
export const WEB_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_REMEMBERED_ACCOUNTS = 5;

export interface RememberedAccount {
	did: string;
	handle: string;
	/** Opaque cookie token for this account (never stored raw). */
	token: string;
	expiresAt: number;
}

function directory(env: PDSEnv) {
	if (!env.TENANTS) return null;
	return env.TENANTS.get(env.TENANTS.idFromName("directory"));
}

/** Raw session tokens from the request cookie, most recent first. */
export function sessionTokensFromRequest(request: Request): string[] {
	const header = request.headers.get("Cookie") ?? "";
	for (const part of header.split(";")) {
		const [name, ...rest] = part.trim().split("=");
		if (name === WEB_SESSION_COOKIE) {
			try {
				const tokens = JSON.parse(
					decodeURIComponent(rest.join("=")),
				) as unknown;
				if (Array.isArray(tokens)) {
					return tokens.filter(
						(token): token is string =>
							typeof token === "string" && /^[0-9a-f]{64}$/.test(token),
					);
				}
			} catch {
				return [];
			}
		}
	}
	return [];
}

function cookieHeader(tokens: string[]): string {
	const value = encodeURIComponent(
		JSON.stringify(tokens.slice(0, MAX_REMEMBERED_ACCOUNTS)),
	);
	const maxAge = Math.floor(WEB_SESSION_TTL_MS / 1000);
	return `${WEB_SESSION_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

export function clearSessionCookieHeader(): string {
	return `${WEB_SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

/** Remembered accounts for this browser, most recent first. */
export async function rememberedAccounts(
	env: PDSEnv,
	request: Request,
): Promise<RememberedAccount[]> {
	const dir = directory(env);
	if (!dir) return [];
	const tokens = sessionTokensFromRequest(request).slice(
		0,
		MAX_REMEMBERED_ACCOUNTS,
	);
	const resolved = await Promise.all(
		tokens.map(async (token) => ({
			token,
			session: await dir
				.getWebSession(await hashUserCode(token))
				.catch(() => null),
		})),
	);
	const accounts: RememberedAccount[] = [];
	for (const { token, session } of resolved) {
		if (session && !accounts.some((account) => account.did === session.did)) {
			accounts.push({ ...session, token });
		}
	}
	return accounts;
}

/**
 * Create a 7-day session for `did` and return the Set-Cookie value
 * that remembers it ahead of any previously remembered accounts.
 */
export async function createWebSession(
	env: PDSEnv,
	request: Request,
	did: string,
	handle: string,
): Promise<string | null> {
	const dir = directory(env);
	if (!dir) return null;
	const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) =>
		b.toString(16).padStart(2, "0"),
	).join("");
	await dir.createWebSession(
		await hashUserCode(token),
		did,
		handle,
		Date.now() + WEB_SESSION_TTL_MS,
	);
	const existing = await rememberedAccounts(env, request);
	const kept = existing
		.filter((account) => account.did !== did)
		.map((account) => account.token);
	return cookieHeader([token, ...kept]);
}

/** Set-Cookie value moving `did` to the front, or null if unknown. */
export async function selectRememberedAccount(
	env: PDSEnv,
	request: Request,
	did: string,
): Promise<string | null> {
	const accounts = await rememberedAccounts(env, request);
	const selected = accounts.find((account) => account.did === did);
	if (!selected) return null;
	return cookieHeader([
		selected.token,
		...accounts
			.filter((account) => account.did !== did)
			.map((account) => account.token),
	]);
}

/** Revoke one remembered session; returns the updated cookie. */
export async function revokeWebSession(
	env: PDSEnv,
	request: Request,
	did?: string,
): Promise<string> {
	const dir = directory(env);
	const accounts = await rememberedAccounts(env, request);
	const target = did
		? accounts.find((account) => account.did === did)
		: accounts[0];
	if (dir && target) {
		await dir.deleteWebSession(await hashUserCode(target.token));
	}
	const kept = accounts
		.filter((account) => account.did !== target?.did)
		.map((account) => account.token);
	return kept.length ? cookieHeader(kept) : clearSessionCookieHeader();
}
