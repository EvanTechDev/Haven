import { afterEach, describe, expect, it, vi } from "vitest";
import { Secp256k1Keypair, verifySignature } from "@atproto/crypto";
import { env } from "./helpers";
import {
	createMigratedTenantAccount,
	createTenantAdminApp,
	resolveTenantAny,
	verifyMigrationServiceJwt,
} from "../src/tenant-admin";
import { createServiceJwt } from "../src/service-auth";
import { PlcFallbackDidDocumentResolver } from "../src/plc-fallback-resolver";
import { blocksToCarFile, MemoryBlockstore, Repo } from "@atproto/repo";

const adminEnv = { ...env, ADMIN_TOKEN: "test-admin-token" };
const adminHeaders = {
	Authorization: "Bearer test-admin-token",
	"Content-Type": "application/json",
};

async function makeInvite(): Promise<string> {
	const app = createTenantAdminApp();
	const res = await app.request(
		"/admin/invites",
		{ method: "POST", headers: adminHeaders, body: JSON.stringify({}) },
		adminEnv,
	);
	return ((await res.json()) as { invite: string }).invite;
}

function stubDidDoc(did: string, keypair: Secp256k1Keypair) {
	vi.stubGlobal(
		"fetch",
		vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.startsWith("https://plc.directory/")) {
				return Response.json({
					"@context": ["https://www.w3.org/ns/did/v1"],
					id: did,
					alsoKnownAs: ["at://migrated.example.com"],
					verificationMethod: [
						{
							id: `${did}#atproto`,
							type: "Multikey",
							controller: did,
							publicKeyMultibase: keypair.did().replace("did:key:", ""),
						},
					],
					service: [
						{
							id: "#atproto_pds",
							type: "AtprotoPersonalDataServer",
							serviceEndpoint: "https://old.example.com",
						},
					],
				});
			}
			throw new Error(`unexpected fetch ${url}`);
		}),
	);
}

function didDoc(did: string, keypair: Secp256k1Keypair) {
	return {
		"@context": ["https://www.w3.org/ns/did/v1"],
		id: did,
		alsoKnownAs: ["at://migrated.example.com"],
		verificationMethod: [
			{
				id: `${did}#atproto`,
				type: "Multikey",
				controller: did,
				publicKeyMultibase: keypair.did().replace("did:key:", ""),
			},
		],
		service: [
			{
				id: "#atproto_pds",
				type: "AtprotoPersonalDataServer",
				serviceEndpoint: "https://old.example.com",
			},
		],
	};
}

/** Serve a queue of DID documents (last one repeats) from plc.directory. */
function stubDidDocQueue(did: string, keypairs: Secp256k1Keypair[]) {
	let calls = 0;
	vi.stubGlobal(
		"fetch",
		vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.startsWith("https://plc.directory/")) {
				const keypair = keypairs[Math.min(calls, keypairs.length - 1)]!;
				calls++;
				return Response.json(didDoc(did, keypair));
			}
			throw new Error(`unexpected fetch ${url}`);
		}),
	);
	return () => calls;
}

describe("inbound migration createAccount", () => {
	afterEach(() => vi.unstubAllGlobals());

	it("verifies service JWT and binds the existing DID deactivated", async () => {
		const did = "did:plc:migrationtest123456";
		const currentKey = await Secp256k1Keypair.create({ exportable: true });
		stubDidDoc(did, currentKey);
		const token = await createServiceJwt({
			iss: did,
			aud: `did:web:${adminEnv.PDS_HOSTNAME}`,
			lxm: "com.atproto.server.createAccount",
			keypair: currentKey,
		});
		await expect(
			verifyMigrationServiceJwt(adminEnv as never, token, did),
		).resolves.toBeUndefined();

		const invite = await makeInvite();
		const result = await createMigratedTenantAccount(adminEnv as never, {
			invite,
			did,
			handle: "migrated.example.com",
			password: "migration-password-123",
			email: "migrated@example.com",
		});
		expect(result.ok).toBe(true);
		if (!result.ok) throw new Error(result.message);
		expect(result.did).toBe(did);
		expect(result.recoveryKey).toBe("");

		const tenant = await resolveTenantAny(adminEnv as never, did);
		expect(tenant?.handle).toBe("migrated.example.com");
		expect(tenant?.config.migrationPending).toBe(true);
		expect(tenant?.config.plcGenesisOperation).toBeUndefined();

		// Invite is single-use and the DID cannot be bound twice.
		const invite2 = await makeInvite();
		const again = await createMigratedTenantAccount(adminEnv as never, {
			invite: invite2,
			did,
			handle: "other.example.com",
			password: "migration-password-123",
		});
		expect(again.ok).toBe(false);
		if (!again.ok) expect(again.error).toBe("AccountAlreadyExists");
	});

	it("rejects wrong audience, lxm and signer", async () => {
		const did = "did:plc:migrationtest789012";
		const currentKey = await Secp256k1Keypair.create({ exportable: true });
		const otherKey = await Secp256k1Keypair.create({ exportable: true });
		stubDidDoc(did, currentKey);
		const base = {
			iss: did,
			aud: `did:web:${adminEnv.PDS_HOSTNAME}`,
			lxm: "com.atproto.server.createAccount",
			keypair: currentKey,
		};
		await expect(
			verifyMigrationServiceJwt(
				adminEnv as never,
				await createServiceJwt({
					...base,
					aud: "did:web:elsewhere.example.com",
				}),
				did,
			),
		).rejects.toThrow(/audience/);
		await expect(
			verifyMigrationServiceJwt(
				adminEnv as never,
				await createServiceJwt({
					...base,
					lxm: "com.atproto.repo.createRecord",
				}),
				did,
			),
		).rejects.toThrow(/not bound/);
		await expect(
			verifyMigrationServiceJwt(
				adminEnv as never,
				await createServiceJwt({ ...base, keypair: otherKey }),
				did,
			),
		).rejects.toThrow(/signature/);
	});
	it("imports over an active empty genesis repo and stays deactivated", async () => {
		const did = "did:plc:migrationimport12345";
		const invite = await makeInvite();
		const result = await createMigratedTenantAccount(adminEnv as never, {
			invite,
			did,
			handle: "imported.example.com",
			password: "migration-password",
		});
		expect(result.ok).toBe(true);
		if (!result.ok) throw new Error(result.message);

		const stub = adminEnv.ACCOUNT.get(adminEnv.ACCOUNT.idFromName(did));
		// Simulate the stuck state: storage initialized active (tenant
		// INITIAL_ACTIVE never reached the DO) and an empty genesis
		// repo lazily created by describeRepo before importRepo.
		await stub.configureAccount({ did, signingKey: result.signingKey });
		await stub.repo().describeRepo();
		expect(await stub.repo().getActive()).toBe(true);

		// CAR of the same DID with one record, as pdsmoover sends.
		const sourceKey = await Secp256k1Keypair.create({ exportable: true });
		const sourceStorage = new MemoryBlockstore();
		let source = await Repo.create(sourceStorage, did, sourceKey);
		source = await source.applyWrites(
			{
				action: "create",
				collection: "app.bsky.feed.post",
				rkey: "3jzfcijpj2z2a",
				record: {
					$type: "app.bsky.feed.post",
					text: "migrated",
					createdAt: new Date().toISOString(),
				},
			},
			sourceKey,
		);
		const car = await blocksToCarFile(source.cid, sourceStorage.blocks);

		const imported = await stub.repo().importRepo(new Uint8Array(car));
		expect(imported.did).toBe(did);
		expect(await stub.repo().getActive()).toBe(false);
		const described = await stub.repo().describeRepo();
		expect(described.collections).toContain("app.bsky.feed.post");
	});

	it("admin activate clears migrationPending and activates the repo", async () => {
		const did = "did:plc:migrationactivate123";
		const invite = await makeInvite();
		const result = await createMigratedTenantAccount(adminEnv as never, {
			invite,
			did,
			handle: "activate.example.com",
			password: "migration-password-123",
		});
		expect(result.ok).toBe(true);
		if (!result.ok) throw new Error(result.message);

		const app = createTenantAdminApp();
		const unauthorized = await app.request(
			"/admin/accounts/activate",
			{
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ did }),
			},
			adminEnv,
		);
		expect(unauthorized.status).toBe(401);

		const res = await app.request(
			"/admin/accounts/activate",
			{
				method: "POST",
				headers: adminHeaders,
				body: JSON.stringify({ did }),
			},
			adminEnv,
		);
		expect(res.status).toBe(200);
		expect(await res.json()).toEqual({
			did,
			handle: "activate.example.com",
			active: true,
		});

		const tenant = await resolveTenantAny(adminEnv as never, did);
		expect(tenant?.config.migrationPending).toBeUndefined();
		const stub = adminEnv.ACCOUNT.get(adminEnv.ACCOUNT.idFromName(did));
		await stub.configureAccount({ did, signingKey: result.signingKey });
		expect(await stub.repo().getActive()).toBe(true);
	});
	it("verifies a hand-built ES256K JWT (raw r||s over sha256 of the signing input)", async () => {
		const did = "did:plc:migrationrawsig12345";
		const keypair = await Secp256k1Keypair.create({ exportable: true });
		stubDidDoc(did, keypair);
		const b64 = (value: unknown) =>
			Buffer.from(JSON.stringify(value)).toString("base64url");
		const now = Math.floor(Date.now() / 1000);
		const signingInput = `${b64({ typ: "JWT", alg: "ES256K" })}.${b64({
			iss: did,
			aud: `did:web:${adminEnv.PDS_HOSTNAME}`,
			lxm: "com.atproto.server.createAccount",
			iat: now,
			exp: now + 300,
		})}`;
		// Secp256k1Keypair.sign hashes with SHA-256 and returns the
		// compact 64-byte r||s signature a JWS ES256K token carries.
		const signature = await keypair.sign(
			new Uint8Array(Buffer.from(signingInput, "utf8")),
		);
		expect(signature.length).toBe(64);
		// verifySignature applies SHA-256 itself: raw input verifies,
		// pre-hashing the input (double hash) must not.
		await expect(
			verifySignature(
				keypair.did(),
				new Uint8Array(Buffer.from(signingInput, "utf8")),
				signature,
				{ allowMalleableSig: true },
			),
		).resolves.toBe(true);
		const prehashed = new Uint8Array(
			await crypto.subtle.digest(
				"SHA-256",
				new TextEncoder().encode(signingInput),
			),
		);
		await expect(
			verifySignature(keypair.did(), prehashed, signature, {
				allowMalleableSig: true,
			}),
		).resolves.toBe(false);

		const token = `${signingInput}.${Buffer.from(signature).toString("base64url")}`;
		await expect(
			verifyMigrationServiceJwt(adminEnv as never, token, did),
		).resolves.toBeUndefined();
	});

	it("ignores a cached DID document after the #atproto key rotates", async () => {
		const did = "did:plc:migrationrotate12345";
		const oldKey = await Secp256k1Keypair.create({ exportable: true });
		const newKey = await Secp256k1Keypair.create({ exportable: true });
		// Prime the isolate cache with the pre-rotation document, then
		// the directory starts serving the rotated key.
		const calls = stubDidDocQueue(did, [oldKey, newKey]);
		await new PlcFallbackDidDocumentResolver().resolve(
			did as `did:plc:${string}`,
		);
		expect(calls()).toBe(1);
		const token = await createServiceJwt({
			iss: did,
			aud: `did:web:${adminEnv.PDS_HOSTNAME}`,
			lxm: "com.atproto.server.createAccount",
			keypair: newKey,
		});
		// noCache resolution must bypass the stale cached key.
		await expect(
			verifyMigrationServiceJwt(adminEnv as never, token, did),
		).resolves.toBeUndefined();
		expect(calls()).toBeGreaterThan(1);
	});

	it("clears the cache and re-resolves once when verification fails", async () => {
		const did = "did:plc:migrationretry123456";
		const oldKey = await Secp256k1Keypair.create({ exportable: true });
		const newKey = await Secp256k1Keypair.create({ exportable: true });
		// First resolution still serves the old key (propagation lag),
		// the retry after cache invalidation serves the rotated key.
		const calls = stubDidDocQueue(did, [oldKey, newKey]);
		const token = await createServiceJwt({
			iss: did,
			aud: `did:web:${adminEnv.PDS_HOSTNAME}`,
			lxm: "com.atproto.server.createAccount",
			keypair: newKey,
		});
		await expect(
			verifyMigrationServiceJwt(adminEnv as never, token, did),
		).resolves.toBeUndefined();
		expect(calls()).toBe(2);
	});
});
