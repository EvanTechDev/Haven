import { describe, expect, it } from "vitest";
import { env } from "./helpers";
import { createDidWebTenant, createTenantAdminApp } from "../src/tenant-admin";

const adminEnv = { ...env, ADMIN_TOKEN: "test-admin-token-0123456789abcdef" };

async function makeInvite(body: Record<string, unknown>) {
	const app = createTenantAdminApp();
	const res = await app.request(
		"/admin/invites",
		{
			method: "POST",
			headers: {
				Authorization: `Bearer ${adminEnv.ADMIN_TOKEN}`,
				"Content-Type": "application/json",
			},
			body: JSON.stringify(body),
		},
		adminEnv,
	);
	expect(res.status).toBe(200);
	return (await res.json()) as {
		invite: string;
		permanent?: boolean;
		expiresAt: number | null;
	};
}

describe("permanent invites", () => {
	it("creates a multi-use invite that never expires", async () => {
		const created = await makeInvite({ permanent: true });
		expect(created.permanent).toBe(true);
		expect(created.expiresAt).toBeNull();

		const first = await createDidWebTenant(adminEnv, {
			invite: created.invite,
			handle: "perm-one.example.com",
			password: "correct horse battery",
		});
		expect(first.ok).toBe(true);

		// Same invite again: not burned by the first use.
		const second = await createDidWebTenant(adminEnv, {
			invite: created.invite,
			handle: "perm-two.example.com",
			password: "correct horse battery",
		});
		expect(second.ok).toBe(true);
	});

	it("still burns ordinary invites after one use", async () => {
		const created = await makeInvite({});
		expect(created.permanent).toBeUndefined();
		expect(typeof created.expiresAt).toBe("number");

		const first = await createDidWebTenant(adminEnv, {
			invite: created.invite,
			handle: "once-one.example.com",
			password: "correct horse battery",
		});
		expect(first.ok).toBe(true);

		const second = await createDidWebTenant(adminEnv, {
			invite: created.invite,
			handle: "once-two.example.com",
			password: "correct horse battery",
		});
		expect(second.ok).toBe(false);
	});
});
