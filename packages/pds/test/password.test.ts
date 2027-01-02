import { describe, expect, it } from "vitest";
import { hash as bcryptHash } from "bcryptjs";
import {
	hashPassword,
	passwordValidationError,
	validPassword,
	verifyPasswordHash,
} from "../src/password";

describe("password validation", () => {
	it("accepts 12 to 1024 characters, including multibyte", () => {
		expect(validPassword("a".repeat(11))).toBe(false);
		expect(validPassword("a".repeat(12))).toBe(true);
		expect(validPassword("a".repeat(1024))).toBe(true);
		expect(validPassword("a".repeat(1025))).toBe(false);
		// 40 CJK characters = 120 UTF-8 bytes: over bcrypt's 72-byte
		// limit, but well within the character limit.
		expect(validPassword("密".repeat(40))).toBe(true);
		expect(validPassword(undefined)).toBe(false);
		expect(validPassword(123456789012)).toBe(false);
	});

	it("distinguishes too short from too long", () => {
		expect(passwordValidationError("short")).toMatch(/at least 12/);
		expect(passwordValidationError("a".repeat(1025))).toMatch(/at most 1024/);
		expect(passwordValidationError("a".repeat(64))).toBeNull();
	});
});

describe("password hashing", () => {
	it("verifies a password longer than bcrypt's 72-byte limit", async () => {
		const password = "correct horse battery staple ".repeat(10);
		const stored = await hashPassword(password);
		expect(await verifyPasswordHash(password, stored)).toBe(true);
		expect(await verifyPasswordHash(`${password}x`, stored)).toBe(false);
	});

	it("distinguishes passwords that differ only after byte 72", async () => {
		const prefix = "a".repeat(72);
		const stored = await hashPassword(`${prefix}-first-tail`);
		expect(await verifyPasswordHash(`${prefix}-first-tail`, stored)).toBe(true);
		// Raw bcrypt would truncate both to the same 72 bytes and
		// accept this; the pre-hash must not.
		expect(await verifyPasswordHash(`${prefix}-other-tail`, stored)).toBe(
			false,
		);
	});

	it("still verifies legacy raw-bcrypt hashes", async () => {
		const password = "legacy-password-123";
		const legacy = await bcryptHash(password, 10);
		expect(await verifyPasswordHash(password, legacy)).toBe(true);
		expect(await verifyPasswordHash("wrong-password-123", legacy)).toBe(false);
	});

	it("rejects malformed stored hashes instead of throwing", async () => {
		expect(await verifyPasswordHash("whatever-12345", "not-a-hash")).toBe(
			false,
		);
		expect(await verifyPasswordHash("whatever-12345", "")).toBe(false);
	});
});
