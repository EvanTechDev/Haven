/**
 * Encryption at rest for Space records, writer state and blobs.
 *
 * Space data is encrypted with AES-256-GCM under a deterministic per-space
 * key derived from the account's `#atproto_kem` private key with HKDF-SHA256.
 * HKDF domain-separates storage encryption from the MAC key usage of the same
 * KEM secret, so the raw P-256 key is never used directly as an AES key.
 *
 * Record bytes use a binary envelope (`CSE1` magic + 12-byte nonce +
 * ciphertext/tag) stored in the existing BLOB column. Values without the
 * magic are legacy plaintext and remain readable; every new write is
 * encrypted. Blob objects use the same envelope and carry an `encrypted=1`
 * marker plus the plaintext size in R2 custom metadata.
 */

import { SpaceError } from "./errors.js";

const encoder = new TextEncoder();
export const SPACE_ENCRYPTION_VERSION = 1;
const MAGIC = new Uint8Array([0x43, 0x53, 0x45, 0x31]); // "CSE1"
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const HKDF_SALT = "cirrus-spaces-at-rest-v1";
const MAX_CACHED_KEYS = 64;

const keyCache = new Map<string, Promise<CryptoKey>>();

function hexToBytes(hex: string): Uint8Array {
	if (hex.length === 0 || hex.length % 2 !== 0) {
		throw new SpaceError("KemKeyUnavailable", "Invalid space encryption key");
	}
	const bytes = new Uint8Array(hex.length / 2);
	for (let i = 0; i < bytes.length; i++) {
		const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
		if (!Number.isFinite(byte)) {
			throw new SpaceError("KemKeyUnavailable", "Invalid space encryption key");
		}
		bytes[i] = byte;
	}
	return bytes;
}

/** Derive the AES-GCM key for one space from its host's KEM private key. */
export function deriveSpaceEncryptionKey(
	kemPrivateKeyHex: string,
	spaceUri: string,
): Promise<CryptoKey> {
	const cacheKey = `${kemPrivateKeyHex}\0${spaceUri}`;
	const cached = keyCache.get(cacheKey);
	if (cached) return cached;
	const promise = (async () => {
		const ikm = hexToBytes(kemPrivateKeyHex);
		const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, [
			"deriveKey",
		]);
		return crypto.subtle.deriveKey(
			{
				name: "HKDF",
				hash: "SHA-256",
				salt: encoder.encode(HKDF_SALT),
				info: encoder.encode(`space:${spaceUri}`),
			},
			base,
			{ name: "AES-GCM", length: 256 },
			false,
			["encrypt", "decrypt"],
		);
	})();
	if (keyCache.size >= MAX_CACHED_KEYS) {
		const oldest = keyCache.keys().next().value;
		if (oldest !== undefined) keyCache.delete(oldest);
	}
	keyCache.set(cacheKey, promise);
	promise.catch(() => keyCache.delete(cacheKey));
	return promise;
}

export function spaceRecordAad(
	spaceUri: string,
	collection: string,
	rkey: string,
	cid: string,
): string {
	return `space-record:${spaceUri}:${collection}:${rkey}:${cid}`;
}

export function spaceWriterAad(spaceUri: string, did: string): string {
	return `space-writer:${spaceUri}:${did}`;
}

export function spaceBlobAad(spaceUri: string, cid: string): string {
	return `space-blob:${spaceUri}:${cid}`;
}

export function isEncryptedSpaceBytes(bytes: Uint8Array): boolean {
	return (
		bytes.length >= MAGIC.length &&
		MAGIC.every((value, index) => bytes[index] === value)
	);
}

/** Encrypt bytes into the versioned `CSE1` envelope. */
export async function encryptSpaceBytes(
	key: CryptoKey,
	plaintext: Uint8Array,
	aad: string,
): Promise<Uint8Array> {
	const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
	const ciphertext = new Uint8Array(
		await crypto.subtle.encrypt(
			{
				name: "AES-GCM",
				iv,
				additionalData: encoder.encode(aad),
			},
			key,
			plaintext,
		),
	);
	const result = new Uint8Array(MAGIC.length + IV_LENGTH + ciphertext.length);
	result.set(MAGIC, 0);
	result.set(iv, MAGIC.length);
	result.set(ciphertext, MAGIC.length + IV_LENGTH);
	return result;
}

/**
 * Decrypt an envelope. Plaintext legacy values (no magic) are returned as-is
 * so existing spaces stay readable; a malformed or unauthenticated envelope
 * fails closed.
 */
export async function decryptSpaceBytes(
	key: CryptoKey,
	stored: Uint8Array,
	aad: string,
): Promise<Uint8Array> {
	if (!isEncryptedSpaceBytes(stored)) {
		throw new SpaceError(
			"SpaceDecryptionFailed",
			"Expected an encrypted space envelope",
		);
	}
	if (stored.length < MAGIC.length + IV_LENGTH + TAG_LENGTH) {
		throw new SpaceError(
			"SpaceDecryptionFailed",
			"Stored space data is not a valid encrypted envelope",
		);
	}
	const iv = stored.subarray(MAGIC.length, MAGIC.length + IV_LENGTH);
	const ciphertext = stored.subarray(MAGIC.length + IV_LENGTH);
	try {
		const plaintext = await crypto.subtle.decrypt(
			{
				name: "AES-GCM",
				iv,
				additionalData: encoder.encode(aad),
			},
			key,
			ciphertext,
		);
		return new Uint8Array(plaintext);
	} catch {
		throw new SpaceError(
			"SpaceDecryptionFailed",
			"Stored space data could not be decrypted with this host key",
		);
	}
}
