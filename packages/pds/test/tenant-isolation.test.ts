import { describe, expect, it } from "vitest";
import { env, runInDurableObject } from "./helpers";
import { AccountDurableObject } from "../src/account-do";
import { TenantDirectoryDurableObject } from "../src/tenant-directory";
import { openTenantData, sealTenantData } from "../src/tenant-crypto";
import { createTenantAdminApp } from "../src/tenant-admin";

async function sha256Base64(value: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(value),
	);
	return btoa(String.fromCharCode(...new Uint8Array(digest)));
}

describe("tenant data encryption", () => {
	it("round-trips data and rejects tampering", async () => {
		const secret = env.ACCOUNT_ENCRYPTION_KEY!;
		const sealed = await sealTenantData(secret, "tenant-private-data");

		await expect(openTenantData(secret, sealed)).resolves.toBe(
			"tenant-private-data",
		);
		await expect(
			openTenantData(secret, `${sealed.slice(0, -4)}AAAA`),
		).rejects.toThrow();
		await expect(
			openTenantData("wrong-encryption-key", sealed),
		).rejects.toThrow();
	});
});

describe("tenant Durable Object isolation", () => {
	it("requires admin authorization to issue invitations", async () => {
		const app = createTenantAdminApp();
		const testEnv = {
			...env,
			ADMIN_TOKEN: "test-admin-token",
		};
		const denied = await app.request(
			"/admin/invites",
			{ method: "POST", body: JSON.stringify({}) },
			testEnv,
		);
		expect(denied.status).toBe(401);

		const response = await app.request(
			"/admin/invites",
			{
				method: "POST",
				headers: {
					Authorization: "Bearer test-admin-token",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({ expiresInDays: 2 }),
			},
			testEnv,
		);
		expect(response.status).toBe(200);
		const result = (await response.json()) as {
			invite: string;
			expiresAt: number;
		};
		expect(result.invite).toHaveLength(64);
		expect(result.expiresAt).toBeGreaterThan(Date.now());

		const invite = await env
			.TENANTS!.get(env.TENANTS!.idFromName("directory"))
			.getInvite(await sha256Base64(result.invite));
		expect(invite?.used).toBe(false);
	});

	it("stores directory accounts and invite state independently", async () => {
		const stub = env.TENANTS!.get(env.TENANTS!.newUniqueId());

		await runInDurableObject(
			stub,
			async (instance: TenantDirectoryDurableObject) => {
				await instance.createInvite("invite-hash", Date.now() + 60_000);
				await instance.putAccount(
					"did:plc:abc123",
					"alice.example.com",
					"sealed",
				);

				expect(await instance.getInvite("invite-hash")).toMatchObject({
					used: false,
				});
				expect(await instance.getAccount("alice.example.com")).toMatchObject({
					did: "did:plc:abc123",
					handle: "alice.example.com",
					sealedConfig: "sealed",
				});
				expect(
					await instance.consumeInvite("invite-hash", "did:plc:abc123"),
				).toBe(true);
				expect(
					await instance.consumeInvite("invite-hash", "did:plc:abc123"),
				).toBe(false);
			},
		);
	});

	it("isolates repository identity and signing configuration by DID", async () => {
		const didA = "did:plc:abc123";
		const didB = "did:plc:def456";
		const stubA = env.ACCOUNT.get(env.ACCOUNT.idFromName(didA));
		const stubB = env.ACCOUNT.get(env.ACCOUNT.idFromName(didB));

		await Promise.all([
			stubA.configureAccount({
				did: didA,
				signingKey: env.SIGNING_KEY,
			}),
			stubB.configureAccount({
				did: didB,
				signingKey: env.SIGNING_KEY,
			}),
		]);
		const [repoA, repoB] = await Promise.all([
			stubA.repo().describeRepo(),
			stubB.repo().describeRepo(),
		]);

		expect(repoA.did).toBe(didA);
		expect(repoB.did).toBe(didB);
	});
});

describe("multi-tenant firehose aggregation", () => {
	it("assigns global seq across accounts, dedupes replays, keeps order", async () => {
		const { encode } = await import("../src/cbor-compat");
		const stub = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		await runInDurableObject(
			stub,
			async (instance: TenantDirectoryDurableObject) => {
				await instance.putAccount("did:plc:aaa", "aaa.example.com", "sealed");
				await instance.putAccount("did:plc:bbb", "bbb.example.com", "sealed");
				const payload = (did: string) =>
					encode({ did, time: new Date().toISOString() }) as Uint8Array;
				const a1 = await instance.ingestFirehoseEvent(
					"did:plc:aaa",
					1,
					"identity",
					payload("did:plc:aaa"),
				);
				const b1 = await instance.ingestFirehoseEvent(
					"did:plc:bbb",
					1,
					"identity",
					payload("did:plc:bbb"),
				);
				const a2 = await instance.ingestFirehoseEvent(
					"did:plc:aaa",
					2,
					"identity",
					payload("did:plc:aaa"),
				);
				expect([a1.seq, b1.seq, a2.seq]).toEqual([1, 2, 3]);
				expect(a1.duplicate).toBe(false);

				const replay = await instance.ingestFirehoseEvent(
					"did:plc:aaa",
					1,
					"identity",
					payload("did:plc:aaa"),
				);
				expect(replay).toEqual({ seq: 1, duplicate: true });

				const b2 = await instance.ingestFirehoseEvent(
					"did:plc:bbb",
					2,
					"identity",
					payload("did:plc:bbb"),
				);
				expect(b2.seq).toBe(4);
			},
		);
	});
});
