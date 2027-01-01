const encoder = new TextEncoder();
const decoder = new TextDecoder();

async function deriveKey(secret: string): Promise<CryptoKey> {
	if (secret.length < 32) {
		throw new Error(
			"ACCOUNT_ENCRYPTION_KEY must contain at least 32 characters",
		);
	}
	const material = await crypto.subtle.digest(
		"SHA-256",
		encoder.encode(secret),
	);
	return crypto.subtle.importKey("raw", material, "AES-GCM", false, [
		"encrypt",
		"decrypt",
	]);
}

/**
 * Sealed tenant data format:
 * - v2 (`v2.<base64 iv|ciphertext>`): AES-GCM with the owning DID as
 *   additional authenticated data, so a sealed config copied into another
 *   tenant's row (or another account DO) fails to decrypt instead of
 *   silently transplanting that tenant's signing key.
 * - v1 (bare base64): no AAD. Written before v2 existed; still readable
 *   so existing deployments keep working, and callers re-seal as v2 on
 *   first read (see resolveTenant / AccountDurableObject).
 */
const V2_PREFIX = "v2.";

export async function sealTenantData(
	secret: string,
	value: string,
	aad?: string,
): Promise<string> {
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const encrypted = new Uint8Array(
		await crypto.subtle.encrypt(
			{
				name: "AES-GCM",
				iv,
				...(aad ? { additionalData: encoder.encode(aad) } : {}),
			},
			await deriveKey(secret),
			encoder.encode(value),
		),
	);
	const result = new Uint8Array(iv.length + encrypted.length);
	result.set(iv);
	result.set(encrypted, iv.length);
	const encoded = btoa(String.fromCharCode(...result));
	return aad ? V2_PREFIX + encoded : encoded;
}

/** True when `sealed` is a legacy v1 value that should be re-sealed. */
export function isLegacySealedData(sealed: string): boolean {
	return !sealed.startsWith(V2_PREFIX);
}

export async function openTenantData(
	secret: string,
	sealed: string,
	aad?: string,
): Promise<string> {
	const isV2 = sealed.startsWith(V2_PREFIX);
	const encoded = isV2 ? sealed.slice(V2_PREFIX.length) : sealed;
	const bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
	if (bytes.length < 29) throw new Error("Invalid encrypted tenant data");
	const iv = bytes.subarray(0, 12);
	const ciphertext = bytes.subarray(12);
	const plaintext = await crypto.subtle.decrypt(
		{
			name: "AES-GCM",
			iv,
			// v2 values are bound to their DID; a v2 value opened without
			// (or with the wrong) AAD fails here, by design.
			...(isV2 && aad ? { additionalData: encoder.encode(aad) } : {}),
		},
		await deriveKey(secret),
		ciphertext,
	);
	return decoder.decode(plaintext);
}
