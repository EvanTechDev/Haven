import { describe, expect, it } from "vitest";
import { generateUserCode, isUserCode, normalizeUserCode } from "../src/codes";
import {
	generateBackupCodes,
	hashBackupCode,
	looksLikeBackupCode,
} from "../src/totp";
import { rateLimitBucket } from "../src/rate-limit";

describe("user codes", () => {
	it("generates XXXXX-XXXXX uppercase codes", () => {
		for (let i = 0; i < 100; i++) {
			expect(isUserCode(generateUserCode())).toBe(true);
		}
	});

	it("normalizes case, spaces, and missing hyphen", () => {
		expect(normalizeUserCode("abcde-fghjk")).toBe("ABCDE-FGHJK");
		expect(normalizeUserCode("abcde fghjk")).toBe("ABCDE-FGHJK");
		expect(normalizeUserCode("abcdefghjk")).toBe("ABCDE-FGHJK");
	});

	it("passes legacy long tokens through untouched", () => {
		const legacy = "a".repeat(64);
		expect(normalizeUserCode(legacy)).toBe(legacy);
		expect(normalizeUserCode("cirrus-0123456789abcdef")).toBe(
			"cirrus-0123456789abcdef",
		);
	});

	it("backup codes use the unified format and hash case-insensitively", async () => {
		const [code] = generateBackupCodes(1);
		expect(isUserCode(code!)).toBe(true);
		expect(looksLikeBackupCode(code!)).toBe(true);
		expect(await hashBackupCode(code!.toLowerCase())).toBe(
			await hashBackupCode(code!),
		);
		// Legacy xxxx-xxxx still recognized.
		expect(looksLikeBackupCode("ab3d-ef5g")).toBe(true);
	});

	it("code verification endpoints are rate limited", () => {
		expect(rateLimitBucket("/xrpc/com.atproto.server.resetPassword")).toBe(
			"codeVerify",
		);
		expect(rateLimitBucket("/xrpc/com.atproto.identity.signPlcOperation")).toBe(
			"codeVerify",
		);
	});
});
