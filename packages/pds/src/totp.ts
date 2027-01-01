/**
 * TOTP (RFC 6238) two-factor authentication primitives.
 *
 * Secrets are 160-bit random values, base32-encoded for authenticator
 * apps. Codes are 6 digits, 30-second step, HMAC-SHA1 (the combination
 * every authenticator app supports). Verification accepts ±1 step for
 * clock drift and returns the matched step so callers can record it and
 * refuse replays of the same (or an older) step.
 */

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const TOTP_STEP_SECONDS = 30;
export const TOTP_DIGITS = 6;

export function base32Encode(bytes: Uint8Array): string {
	let bits = 0;
	let value = 0;
	let out = "";
	for (const byte of bytes) {
		value = (value << 8) | byte;
		bits += 8;
		while (bits >= 5) {
			out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
	return out;
}

export function base32Decode(input: string): Uint8Array {
	const clean = input.toUpperCase().replace(/[\s=-]/g, "");
	let bits = 0;
	let value = 0;
	const out: number[] = [];
	for (const char of clean) {
		const idx = BASE32_ALPHABET.indexOf(char);
		if (idx === -1) throw new Error("Invalid base32 character");
		value = (value << 5) | idx;
		bits += 5;
		if (bits >= 8) {
			out.push((value >>> (bits - 8)) & 0xff);
			bits -= 8;
		}
	}
	return new Uint8Array(out);
}

/** Generate a fresh 160-bit TOTP secret, base32-encoded. */
export function generateTotpSecret(): string {
	return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

/** otpauth:// URI for authenticator-app enrollment (QR code payload). */
export function totpUri(
	secret: string,
	account: string,
	issuer: string,
): string {
	const label = encodeURIComponent(`${issuer}:${account}`);
	const params = new URLSearchParams({
		secret,
		issuer,
		algorithm: "SHA1",
		digits: String(TOTP_DIGITS),
		period: String(TOTP_STEP_SECONDS),
	});
	return `otpauth://totp/${label}?${params.toString()}`;
}

async function hotp(secretBytes: Uint8Array, counter: number): Promise<string> {
	const counterBytes = new Uint8Array(8);
	new DataView(counterBytes.buffer).setBigUint64(0, BigInt(counter));
	const key = await crypto.subtle.importKey(
		"raw",
		secretBytes as BufferSource,
		{ name: "HMAC", hash: "SHA-1" },
		false,
		["sign"],
	);
	const mac = new Uint8Array(
		await crypto.subtle.sign("HMAC", key, counterBytes as BufferSource),
	);
	const offset = mac[mac.length - 1]! & 0x0f;
	const binary =
		((mac[offset]! & 0x7f) << 24) |
		(mac[offset + 1]! << 16) |
		(mac[offset + 2]! << 8) |
		mac[offset + 3]!;
	return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

/** Current step number for a timestamp (ms). */
export function totpStep(nowMs: number): number {
	return Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);
}

/** Code for a specific step (used by tests and verification). */
export async function totpCodeForStep(
	secret: string,
	step: number,
): Promise<string> {
	return hotp(base32Decode(secret), step);
}

function constantTimeEqual(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	return diff === 0;
}

/**
 * Verify a user-supplied code against the secret, accepting the previous,
 * current and next step. Returns the matched step, or null. Callers must
 * persist the step and reject codes at or below the last accepted step
 * (replay protection) — see AccountStore.consumeTotpStep.
 */
export async function verifyTotpCode(
	secret: string,
	code: string,
	nowMs: number = Date.now(),
): Promise<number | null> {
	const normalized = code.replace(/[\s-]/g, "");
	if (!/^\d{6}$/.test(normalized)) return null;
	const secretBytes = base32Decode(secret);
	const step = totpStep(nowMs);
	for (const candidate of [step, step - 1, step + 1]) {
		if (constantTimeEqual(await hotp(secretBytes, candidate), normalized)) {
			return candidate;
		}
	}
	return null;
}

/**
 * One-time backup codes: 10 codes of the form xxxx-xxxx (lowercase
 * alphanumerics, ~41 bits each). Only SHA-256 hashes are stored.
 */
export function generateBackupCodes(count = 10): string[] {
	const chars = "abcdefghjkmnpqrstuvwxyz23456789";
	const codes: string[] = [];
	for (let i = 0; i < count; i++) {
		const bytes = crypto.getRandomValues(new Uint8Array(8));
		const raw = [...bytes].map((b) => chars[b % chars.length]).join("");
		codes.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
	}
	return codes;
}

export async function hashBackupCode(code: string): Promise<string> {
	const normalized = code.toLowerCase().replace(/[\s-]/g, "");
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(normalized),
	);
	return [...new Uint8Array(digest)]
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

/** True when the supplied factor looks like a backup code, not a TOTP code. */
export function looksLikeBackupCode(code: string): boolean {
	return (
		/^[a-z0-9]{4}-?[a-z0-9]{4}$/i.test(code.trim()) &&
		!/^\d{6}$/.test(code.trim())
	);
}
