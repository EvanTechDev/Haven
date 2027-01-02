/**
 * Account password hashing and validation.
 *
 * bcrypt silently truncates its input at 72 bytes, so hashing a long
 * password directly would make every password sharing the first 72
 * bytes equivalent. Instead the password is pre-hashed with SHA-256
 * and base64-encoded (44 characters, no NUL bytes) before bcrypt, so
 * passwords of any accepted length are distinguished in full.
 *
 * Hashes stored before this scheme existed are bcrypt of the raw
 * password; verification falls back to the raw comparison so existing
 * accounts keep working. New hashes are always pre-hashed.
 */

import { compare as bcryptCompare, hash as bcryptHash } from "bcryptjs";

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 1024;

function characterCount(password: string): number {
	// Code points, so astral characters count once. The length guard
	// keeps a huge input from being spread just to reject it: more
	// than 2 UTF-16 units per character already proves it is too long.
	if (password.length > PASSWORD_MAX_LENGTH * 2) {
		return PASSWORD_MAX_LENGTH + 1;
	}
	return [...password].length;
}

/**
 * Why a candidate password is unacceptable, or null when it is fine.
 * Distinguishes too-short from too-long so callers can say which.
 */
export function passwordValidationError(password: unknown): string | null {
	if (typeof password !== "string" || password.length === 0) {
		return "Password is required";
	}
	const length = characterCount(password);
	if (length < PASSWORD_MIN_LENGTH) {
		return `Password must be at least ${PASSWORD_MIN_LENGTH} characters`;
	}
	if (length > PASSWORD_MAX_LENGTH) {
		return `Password must be at most ${PASSWORD_MAX_LENGTH} characters`;
	}
	return null;
}

export function validPassword(password: unknown): password is string {
	return passwordValidationError(password) === null;
}

async function prehash(password: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(password),
	);
	return Buffer.from(digest).toString("base64");
}

/** Hash a password for storage (SHA-256 + base64, then bcrypt). */
export async function hashPassword(password: string): Promise<string> {
	return bcryptHash(await prehash(password), 10);
}

/**
 * Verify a password against a stored hash. Tries the current
 * pre-hashed scheme first, then the legacy raw-bcrypt scheme so
 * hashes stored before pre-hashing still verify.
 */
export async function verifyPasswordHash(
	password: string,
	passwordHash: string,
): Promise<boolean> {
	if (!passwordHash) return false;
	try {
		if (await bcryptCompare(await prehash(password), passwordHash)) {
			return true;
		}
	} catch {
		return false;
	}
	try {
		return await bcryptCompare(password, passwordHash);
	} catch {
		return false;
	}
}
