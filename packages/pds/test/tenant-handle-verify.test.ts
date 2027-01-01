import { afterEach, describe, expect, it, vi } from "vitest";
import { isAdmin, verifyHandleDns } from "../src/tenant-admin";

describe("verifyHandleDns", () => {
	afterEach(() => vi.unstubAllGlobals());

	it("accepts a matching _atproto TXT record", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(async () =>
				Response.json({ Answer: [{ data: '"did=did:plc:test"' }] }),
			),
		);
		await expect(
			verifyHandleDns("alice.example.com", "did:plc:test"),
		).resolves.toBe("verified");
	});

	it("returns null when the TXT record is missing or belongs to another DID", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(async () =>
				Response.json({ Answer: [{ data: '"did=did:plc:other"' }] }),
			),
		);
		await expect(
			verifyHandleDns("alice.example.com", "did:plc:test"),
		).resolves.toBeNull();
	});

	it("throws when the DNS-over-HTTPS request fails", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(async () => new Response("no", { status: 503 })),
		);
		await expect(
			verifyHandleDns("alice.example.com", "did:plc:test"),
		).rejects.toThrow(/DNS verification request failed/);
	});
});

describe("isAdmin", () => {
	const env = { ADMIN_TOKEN: "a".repeat(32) } as never;
	it("accepts only the exact bearer token", () => {
		expect(
			isAdmin(
				new Request("https://pds.test/admin/accounts", {
					headers: { Authorization: `Bearer ${"a".repeat(32)}` },
				}),
				env,
			),
		).toBe(true);
		expect(
			isAdmin(
				new Request("https://pds.test/admin/accounts", {
					headers: { Authorization: `Bearer ${"b".repeat(32)}` },
				}),
				env,
			),
		).toBe(false);
		expect(
			isAdmin(new Request("https://pds.test/admin/accounts"), env),
		).toBe(false);
	});
});
