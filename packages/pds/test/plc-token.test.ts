import { afterEach, describe, expect, it, vi } from "vitest";
import { env } from "./helpers";
import { createTenantAccount, createTenantAdminApp } from "../src/tenant-admin";
import { isUserCode } from "../src/codes";

const adminEnv = { ...env, ADMIN_TOKEN: "test-admin-token" };
const adminHeaders = {
	Authorization: "Bearer test-admin-token",
	"Content-Type": "application/json",
};

describe("admin PLC token", () => {
	afterEach(() => vi.unstubAllGlobals());

	it("mints a valid migration token for a tenant, admin-only", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input);
				if (url.startsWith("https://plc.directory/")) {
					if (init?.method === "POST") return new Response("OK");
					return Response.json([
						{
							did: decodeURIComponent(
								url.replace("https://plc.directory/", "").split("/")[0]!,
							),
							operation: { type: "plc_operation", prev: null, sig: "x" },
							cid: "bafytest",
							nullified: false,
							createdAt: new Date().toISOString(),
						},
					]);
				}
				throw new Error(`unexpected fetch ${url}`);
			}),
		);

		const app = createTenantAdminApp();
		const inviteRes = await app.request(
			"/admin/invites",
			{ method: "POST", headers: adminHeaders, body: JSON.stringify({}) },
			adminEnv,
		);
		const { invite } = (await inviteRes.json()) as { invite: string };

		const result = await createTenantAccount(adminEnv as never, {
			invite,
			handle: "plctoken.example.com",
			password: "correct horse battery",
			activate: false,
		});
		expect(result.ok).toBe(true);
		if (!result.ok) throw new Error("expected account creation to succeed");
		const did = result.did;

		// Unauthenticated and unknown-DID requests are rejected.
		const unauthed = await app.request(
			`/admin/accounts/plc-token?did=${encodeURIComponent(did)}`,
			{},
			adminEnv,
		);
		expect(unauthed.status).toBe(401);
		const unknown = await app.request(
			"/admin/accounts/plc-token?did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
			{ headers: adminHeaders },
			adminEnv,
		);
		expect(unknown.status).toBe(404);

		const res = await app.request(
			`/admin/accounts/plc-token?did=${encodeURIComponent(did)}`,
			{ headers: adminHeaders },
			adminEnv,
		);
		expect(res.status).toBe(200);
		const body = (await res.json()) as {
			did: string;
			handle: string;
			token: string;
			expiresAt: number;
		};
		expect(body.did).toBe(did);
		expect(body.handle).toBe("plctoken.example.com");
		expect(body.expiresAt).toBeGreaterThan(Date.now());

		// Short XXXXX-XXXXX code, stored hashed on the account for
		// signPlcOperation to consume.
		expect(isUserCode(body.token)).toBe(true);
		expect(isUserCode(invite)).toBe(true);
	});
});
