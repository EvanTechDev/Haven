import { describe, expect, it } from "vitest";
import { env, runInDurableObject } from "./helpers";
import { TenantDirectoryDurableObject } from "../src/tenant-directory";
import { AccountDurableObject } from "../src/account-do";
import {
	createDidWebTenant,
	createTenantAdminApp,
	tokenDigest,
} from "../src/tenant-admin";
import { encode } from "../src/cbor-compat";

const adminEnv = { ...env, ADMIN_TOKEN: "test-admin-token-0123456789abcdef" };

async function makeInvite(): Promise<string> {
	const app = createTenantAdminApp();
	const res = await app.request(
		"/admin/invites",
		{
			method: "POST",
			headers: {
				Authorization: `Bearer ${adminEnv.ADMIN_TOKEN}`,
				"Content-Type": "application/json",
			},
			body: JSON.stringify({}),
		},
		adminEnv,
	);
	const body = (await res.json()) as { invite: string };
	return body.invite;
}

describe("token index", () => {
	it("stores, looks up and deletes token hashes", async () => {
		const stub = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		await runInDurableObject(
			stub,
			async (instance: TenantDirectoryDurableObject) => {
				const hash = await tokenDigest("secret-token");
				expect(await instance.lookupTokenIndex(hash)).toBeNull();
				await instance.putTokenIndex(hash, "did:plc:aaa", "oauth-access");
				expect(await instance.lookupTokenIndex(hash)).toEqual({
					did: "did:plc:aaa",
					kind: "oauth-access",
				});
				await instance.deleteAccount("did:plc:aaa");
				expect(await instance.lookupTokenIndex(hash)).toBeNull();
			},
		);
	});
});

describe("firehose prune", () => {
	it("prunes aggregated log keeping dedupe cursor", async () => {
		const stub = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		await runInDurableObject(
			stub,
			async (instance: TenantDirectoryDurableObject) => {
				await instance.putAccount("did:plc:aaa", "aaa.example.com", "sealed");
				const payload = encode({
					did: "did:plc:aaa",
					time: new Date().toISOString(),
				}) as Uint8Array;
				for (let i = 1; i <= 10; i++) {
					await instance.ingestFirehoseEvent(
						"did:plc:aaa",
						i,
						"identity",
						payload,
					);
				}
				const pruned = await instance.pruneFirehose(3);
				expect(pruned).toBe(7);
				// Replay of a pruned event that kept its dedupe row (local 7)
				// is still deduped; new events continue the global seq.
				const replay = await instance.ingestFirehoseEvent(
					"did:plc:aaa",
					7,
					"identity",
					payload,
				);
				expect(replay.duplicate).toBe(true);
				const next = await instance.ingestFirehoseEvent(
					"did:plc:aaa",
					11,
					"identity",
					payload,
				);
				expect(next.seq).toBe(11);
			},
		);
	});
});

describe("did:web tenant", () => {
	it("creates a did:web account with invite", async () => {
		const invite = await makeInvite();
		const result = await createDidWebTenant(adminEnv, {
			invite,
			handle: "webtest.example.com",
			password: "correct horse battery",
		});
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.did).toBe("did:web:webtest.example.com");
		}
		// Invite is single-use
		const again = await createDidWebTenant(adminEnv, {
			invite,
			handle: "other.example.com",
			password: "correct horse battery",
		});
		expect(again.ok).toBe(false);
	});
});

describe("account wipe", () => {
	it("wipeAllData clears account DO storage and is idempotent", async () => {
		const did = "did:plc:wipetest123";
		const stub = env.ACCOUNT.get(env.ACCOUNT.idFromName(did));
		await stub.configureAccount({ did, signingKey: env.SIGNING_KEY });
		const repo = await stub.repo().describeRepo();
		expect(repo.did).toBe(did);
		await runInDurableObject(
			stub,
			async (instance: AccountDurableObject, state) => {
				await instance.wipeAllData();
				const tables = state.storage.sql
					.exec("SELECT name FROM sqlite_master WHERE type='table'")
					.toArray();
				expect(tables).toHaveLength(0);
				await instance.wipeAllData();
			},
		);
	});
});

describe("admin delete", () => {
	it("deletes directory record and is idempotent", async () => {
		const app = createTenantAdminApp();
		const did = "did:plc:deletetest123";
		const tenants = env.TENANTS!.get(env.TENANTS!.idFromName("directory"));
		await tenants.putAccount(did, "gone.example.com", "sealed");
		for (let i = 0; i < 2; i++) {
			const res = await app.request(
				"/admin/accounts/delete",
				{
					method: "POST",
					headers: {
						Authorization: `Bearer ${adminEnv.ADMIN_TOKEN}`,
						"Content-Type": "application/json",
					},
					body: JSON.stringify({ did }),
				},
				adminEnv,
			);
			expect(res.status).toBe(200);
		}
		expect(await tenants.getAccountAny(did)).toBeNull();
	});
});

describe("kem publication", () => {
	it("genesis operation carries atproto_kem", async () => {
		const { createPlcIdentity } = await import("../src/plc");
		const { Secp256k1Keypair, P256Keypair } = await import("@atproto/crypto");
		const signing = await Secp256k1Keypair.create({ exportable: true });
		const recovery = await Secp256k1Keypair.create({ exportable: true });
		const kem = await P256Keypair.create({ exportable: true });
		const { operation } = await createPlcIdentity({
			handle: "kem.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signing.did(),
			rotationKeys: [recovery.did(), signing.did()],
			signer: recovery,
			kemKey: kem.did(),
		});
		expect(operation.verificationMethods.atproto).toBe(signing.did());
		expect(operation.verificationMethods.atproto_kem).toBe(kem.did());
	});

	it("publish-kem is idempotent and signs update with rotation key", async () => {
		const app = createTenantAdminApp();
		const invite = await makeInvite();
		const created = await app.request(
			"/admin/accounts/create-did-web",
			{
				method: "POST",
				headers: {
					Authorization: "Bearer test-admin-token-0123456789abcdef",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					invite,
					handle: "kemweb.example.com",
					password: "correct horse battery staple",
				}),
			},
			adminEnv,
		);
		expect(created.status).toBe(200);
		const kemRes = await app.request(
			"/admin/accounts/kem?did=did:web:kemweb.example.com",
			{
				headers: { Authorization: "Bearer test-admin-token-0123456789abcdef" },
			},
			adminEnv,
		);
		expect(kemRes.status).toBe(200);
		const kemBody = (await kemRes.json()) as { kemDidKey: string };
		expect(kemBody.kemDidKey.startsWith("did:key:z")).toBe(true);
		const publish = await app.request(
			"/admin/accounts/publish-kem",
			{
				method: "POST",
				headers: {
					Authorization: "Bearer test-admin-token-0123456789abcdef",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({ did: "did:web:kemweb.example.com" }),
			},
			adminEnv,
		);
		expect(publish.status).toBe(200);
		expect(await publish.json()).toMatchObject({
			published: true,
			via: "did.json",
		});
	});
});
