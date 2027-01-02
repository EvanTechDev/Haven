/**
 * Human-typed codes (invites, email confirmation, password reset,
 * PLC operation signature) in the official atproto shape:
 * `XXXXX-XXXXX`, uppercase alphanumeric.
 *
 * Alphabet excludes 0/O and 1/I/L look-alikes: 31 symbols, 10 chars
 * ≈ 49.5 bits of entropy. Combined with expiry, single-use (except
 * permanent invites), hashed storage, and rate-limited verification
 * endpoints, online guessing is infeasible.
 *
 * Legacy codes (64-hex invites, base64url email tokens, stateless
 * PLC tokens, `cirrus-…` invite codes) remain verifiable until they
 * expire or are consumed: normalization only rewrites input that
 * already looks like a short code, everything else passes through
 * untouched for the legacy hash lookup.
 */

const ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const CODE_RE = /^[A-Z2-9]{5}-[A-Z2-9]{5}$/;

export function generateUserCode(): string {
	const chars: string[] = [];
	// Rejection sampling: 31 does not divide 256, so bytes >= 248
	// (31*8) would bias the first symbols.
	while (chars.length < 10) {
		for (const byte of crypto.getRandomValues(new Uint8Array(16))) {
			if (byte >= 248) continue;
			chars.push(ALPHABET[byte % ALPHABET.length]!);
			if (chars.length === 10) break;
		}
	}
	return `${chars.slice(0, 5).join("")}-${chars.slice(5).join("")}`;
}

export function isUserCode(value: string): boolean {
	return CODE_RE.test(value);
}

/**
 * Canonical form of a user-typed code: case-insensitive, hyphens and
 * spaces optional (`abcde fghjk`, `abcdefghjk` both work). Input
 * that cannot be a short code is returned trimmed but otherwise
 * untouched, so legacy long tokens still hash to their stored value.
 */
export function normalizeUserCode(input: string): string {
	const trimmed = input.trim();
	const compact = trimmed.toUpperCase().replace(/[\s-]/g, "");
	if (/^[A-Z2-9]{10}$/.test(compact)) {
		return `${compact.slice(0, 5)}-${compact.slice(5)}`;
	}
	return trimmed;
}

/** SHA-256 hex of a code, for hashed-at-rest storage. */
export async function hashUserCode(code: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(code),
	);
	return Array.from(new Uint8Array(digest), (byte) =>
		byte.toString(16).padStart(2, "0"),
	).join("");
}
