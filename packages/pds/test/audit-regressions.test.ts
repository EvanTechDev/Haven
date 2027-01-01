import { describe, expect, it } from "vitest";
import { env, runInDurableObject, worker } from "./helpers";
import { validateClaimableHandle } from "../src/handle-policy";
import { isAllowedBlobMime, isValidBlobCid } from "../src/repo/blobs";
import { checkRateLimit, resetRateLimits } from "../src/rate-limit";
import {
	isLegacySealedData,
	openTenantData,
	sealTenantData,
} from "../src/tenant-crypto";
import { Sequencer } from "../src/repo/sequencer";
import { Firehose } from "../src/repo/firehose";
import { encode } from "../src/cbor-compat";
import type { TenantDirectoryDurableObject } from "../src/tenant-directory";

const accountStub = () => env.ACCOUNT.get(env.ACCOUNT.idFromName("account"));

async function login(identifier = "alice.test", password = "test-password") {
	const res = await worker.fetch(
		new Request("http://pds.test/xrpc/com.atproto.server.createSession", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ identifier, password }),
		}),
		env,
	);
	return res;
}

async function oauthToken(scope: string): Promise<string> {
	const accessToken = `oauth-audit-${crypto.randomUUID()}`;
	const stub = accountStub();
	await (
		await stub.authStore()
	).saveTokens({
		accessToken,
		refreshToken: `refresh-${accessToken}`,
		clientId: "https://example.com/client-metadata.json",
		sub: env.DID,
		scope,
		issuedAt: Date.now(),
		accessExpiresAt: Date.now() + 60_000,
		refreshExpiresAt: Date.now() + 3_600_000,
		familyId: crypto.randomUUID(),
	});
	return `DPoP ${accessToken}`;
}

function xrpc(path: string, init: RequestInit = {}): Promise<Response> {
	return worker.fetch(new Request(`http://pds.test/xrpc/${path}`, init), env);
}

describe("OAuth scope privilege escalation", () => {
	it("low-scope OAuth token cannot manage account credentials", async () => {
		const auth = await oauthToken("atproto");
		for (const [path, init] of [
			[
				"com.atproto.server.createAppPassword",
				{
					method: "POST",
					headers: {
						"Content-Type": "application/json",
						Authorization: auth,
					},
					body: JSON.stringify({ name: "evil" }),
				},
			],
			[
				"com.atproto.server.listAppPasswords",
				{ headers: { Authorization: auth } },
			],
			[
				"com.atproto.server.revokeAppPassword",
				{
					method: "POST",
					headers: {
						"Content-Type": "application/json",
						Authorization: auth,
					},
					body: JSON.stringify({ name: "x" }),
				},
			],
			[
				"com.atproto.server.deactivateAccount",
				{ method: "POST", headers: { Authorization: auth } },
			],
			[
				"com.atproto.server.deleteAccount",
				{
					method: "POST",
					headers: {
						"Content-Type": "application/json",
						Authorization: auth,
					},
					body: JSON.stringify({ password: "test-password" }),
				},
			],
			[
				"com.atproto.identity.updateHandle",
				{
					method: "POST",
					headers: {
						"Content-Type": "application/json",
						Authorization: auth,
					},
					body: JSON.stringify({ handle: "evil.test" }),
				},
			],
			[
				"com.atproto.server.getServiceAuth?aud=did:web:api.bsky.app&lxm=app.bsky.feed.getTimeline",
				{ headers: { Authorization: auth } },
			],
		] as Array<[string, RequestInit]>) {
			const res = await xrpc(path, init);
			expect(res.status, path).toBe(403);
		}
	});

	it("getServiceAuth requires lxm and forbids self audience", async () => {
		const headers = { Authorization: `Bearer ${env.AUTH_TOKEN}` };
		expect(
			(
				await xrpc(
					"com.atproto.server.getServiceAuth?aud=did:web:api.bsky.app",
					{ headers },
				)
			).status,
		).toBe(400);
		expect(
			(
				await xrpc(
					`com.atproto.server.getServiceAuth?aud=did:web:${env.PDS_HOSTNAME}&lxm=com.atproto.repo.uploadBlob`,
					{ headers },
				)
			).status,
		).toBe(200);
		expect(
			(
				await xrpc(
					`com.atproto.server.getServiceAuth?aud=did:web:${env.PDS_HOSTNAME}&lxm=app.bsky.feed.getTimeline`,
					{ headers },
				)
			).status,
		).toBe(400);
		expect(
			(
				await xrpc(
					"com.atproto.server.getServiceAuth?aud=did:web:api.bsky.app&lxm=com.atproto.server.createSession",
					{ headers },
				)
			).status,
		).toBe(400);
	});
});

describe("blob safety", () => {
	it("rejects traversal CIDs in sync.getBlob", async () => {
		for (const cid of [
			"staged/bafkreiabc",
			"../did:plc:other/bafkreiabc",
			"space/at:space/x",
			"bafkreiabc/../../etc",
			"not-a-cid",
		]) {
			const res = await xrpc(
				`com.atproto.sync.getBlob?did=${env.DID}&cid=${encodeURIComponent(cid)}`,
			);
			expect(res.status, cid).toBe(400);
		}
	});

	it("validates blob CIDs and MIME allowlist", () => {
		expect(
			isValidBlobCid(
				"bafkreidwslb22nkaxoadyaqlhlxgntmiq4jdenhkbrxhcq6avxlt75br5u",
			),
		).toBe(true);
		expect(isValidBlobCid("staged/x")).toBe(false);
		expect(isAllowedBlobMime("text/html")).toBe(false);
		expect(isAllowedBlobMime("image/svg+xml")).toBe(false);
		expect(isAllowedBlobMime("image/png")).toBe(true);
		expect(isAllowedBlobMime("video/mp4")).toBe(true);
	});

	it("refuses text/html uploads", async () => {
		const res = await xrpc("com.atproto.repo.uploadBlob", {
			method: "POST",
			headers: {
				"Content-Type": "text/html",
				Authorization: `Bearer ${env.AUTH_TOKEN}`,
			},
			body: "<script>alert(1)</script>",
		});
		expect(res.status).toBe(400);
	});
});

describe("revocable sessions", () => {
	it("logout revokes access and refresh", async () => {
		const body = (await (await login()).json()) as {
			accessJwt: string;
			refreshJwt: string;
		};
		const del = await xrpc("com.atproto.server.deleteSession", {
			method: "POST",
			headers: { Authorization: `Bearer ${body.refreshJwt}` },
		});
		expect(del.status).toBe(200);
		const get = await xrpc("com.atproto.server.getSession", {
			headers: { Authorization: `Bearer ${body.accessJwt}` },
		});
		expect(get.status).toBe(401);
		const refresh = await xrpc("com.atproto.server.refreshSession", {
			method: "POST",
			headers: { Authorization: `Bearer ${body.refreshJwt}` },
		});
		expect(refresh.status).toBe(400);
	});

	it("refresh rotation: replaying the old refresh kills the family", async () => {
		const body = (await (await login()).json()) as {
			accessJwt: string;
			refreshJwt: string;
		};
		const rotated = await xrpc("com.atproto.server.refreshSession", {
			method: "POST",
			headers: { Authorization: `Bearer ${body.refreshJwt}` },
		});
		expect(rotated.status).toBe(200);
		const pair = (await rotated.json()) as {
			accessJwt: string;
			refreshJwt: string;
		};
		// Replay the consumed refresh token.
		const replay = await xrpc("com.atproto.server.refreshSession", {
			method: "POST",
			headers: { Authorization: `Bearer ${body.refreshJwt}` },
		});
		expect(replay.status).toBe(400);
		// The whole family is revoked, including the rotated pair.
		const get = await xrpc("com.atproto.server.getSession", {
			headers: { Authorization: `Bearer ${pair.accessJwt}` },
		});
		expect(get.status).toBe(401);
	});

	it("login is case-insensitive and failures are generic", async () => {
		expect((await login("ALICE.TEST")).status).toBe(200);
		const unknown = await login("nobody.test", "whatever-password");
		const wrong = await login("alice.test", "wrong-password");
		expect(unknown.status).toBe(401);
		expect(wrong.status).toBe(401);
		expect(await unknown.json()).toEqual(await wrong.json());
	});
});

describe("handle policy", () => {
	const policyEnv = { ...env, PDS_HOSTNAME: "pds.xyehr.cn" };
	it("rejects reserved and multi-level handles", () => {
		for (const handle of [
			"xyehr.cn",
			"pds.xyehr.cn",
			"admin.xyehr.cn",
			"www.xyehr.cn",
			"a.b.xyehr.cn",
			"alice.local",
		]) {
			expect(validateClaimableHandle(policyEnv, handle), handle).not.toBeNull();
		}
		expect(validateClaimableHandle(policyEnv, "alice.xyehr.cn")).toBeNull();
		expect(validateClaimableHandle(policyEnv, "alice.example.com")).toBeNull();
	});
});

describe("rate limiting and body limits", () => {
	it("fixed window blocks after the limit", () => {
		resetRateLimits();
		const now = Date.now();
		for (let i = 0; i < 30; i++) {
			expect(checkRateLimit("createSession", "1.2.3.4", now).allowed).toBe(
				true,
			);
		}
		expect(checkRateLimit("createSession", "1.2.3.4", now).allowed).toBe(false);
		expect(checkRateLimit("createSession", null, now).allowed).toBe(true);
		resetRateLimits();
	});

	it("oversized JSON body is refused with 413", async () => {
		const res = await xrpc("com.atproto.server.createSession", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ identifier: "x".repeat(2 * 1024 * 1024) }),
		});
		expect(res.status).toBe(413);
	});
});

describe("tenant config AAD", () => {
	it("v2 ciphertext is bound to its DID; legacy still opens", async () => {
		const secret = "test-secret-at-least-32-characters-long";
		const sealed = await sealTenantData(secret, "config", "did:plc:aaa");
		expect(isLegacySealedData(sealed)).toBe(false);
		expect(await openTenantData(secret, sealed, "did:plc:aaa")).toBe("config");
		await expect(
			openTenantData(secret, sealed, "did:plc:bbb"),
		).rejects.toThrow();
		const legacy = await sealTenantData(secret, "old");
		expect(isLegacySealedData(legacy)).toBe(true);
		expect(await openTenantData(secret, legacy)).toBe("old");
	});
});

describe("firehose backfill", () => {
	it("pages past 1000 events without skipping", async () => {
		const stub = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		await runInDurableObject(
			stub,
			async (instance: TenantDirectoryDurableObject, state) => {
				await instance.putAccount("did:plc:aaa", "aaa.example.com", "sealed");
				const payload = encode({
					did: "did:plc:aaa",
					time: new Date().toISOString(),
				}) as Uint8Array;
				for (let i = 1; i <= 1200; i++) {
					await instance.ingestFirehoseEvent(
						"did:plc:aaa",
						i,
						"identity",
						payload,
					);
				}
				const sequencer = new Sequencer(state.storage.sql);
				const sent: number[] = [];
				const fakeWs = {
					attachment: { cursor: 0 } as { cursor: number },
					send(frame: Uint8Array) {
						// seq is inside the CBOR body; decode via frame scan
						// is brittle — instead track via cursor attachment.
						void frame;
						sent.push(this.attachment.cursor);
					},
					deserializeAttachment() {
						return this.attachment;
					},
					serializeAttachment(value: { cursor: number }) {
						this.attachment = value;
					},
					close() {},
				};
				const firehose = new Firehose(sequencer, () => []);
				await firehose.backfill(fakeWs as never, 0);
				expect(fakeWs.attachment.cursor).toBe(1200);
				expect(sent.length).toBe(1200);
			},
		);
	});

	it("rejects ingest for unknown/deleted accounts", async () => {
		const stub = env.TENANTS!.get(env.TENANTS!.newUniqueId());
		await runInDurableObject(
			stub,
			async (instance: TenantDirectoryDurableObject) => {
				const payload = encode({
					did: "did:plc:ghost",
					time: new Date().toISOString(),
				}) as Uint8Array;
				const result = await instance.ingestFirehoseEvent(
					"did:plc:ghost",
					1,
					"commit",
					payload,
				);
				expect(result.duplicate).toBe(true);
				expect(result.seq).toBe(0);
			},
		);
	});
});

describe("concurrent repo writes", () => {
	it("serializes parallel creates into sequential commits", async () => {
		const stub = accountStub();
		const results = await Promise.all(
			Array.from({ length: 8 }, (_, i) =>
				stub.repo().createRecord("app.bsky.feed.post", undefined, {
					$type: "app.bsky.feed.post",
					text: `concurrent ${i} ${crypto.randomUUID()}`,
					createdAt: new Date().toISOString(),
				}),
			),
		);
		const revs = new Set(results.map((r) => r.commit.rev));
		expect(revs.size).toBe(8);
	});
});

describe("describeServer / describeRepo / listRepos", () => {
	it("describeServer reports PDS DID and blob limits", async () => {
		const res = await xrpc("com.atproto.server.describeServer");
		const body = (await res.json()) as Record<string, unknown>;
		expect(body.did).toBe(`did:web:${env.PDS_HOSTNAME}`);
		expect(body.blobUploadLimit).toBeGreaterThan(0);
		expect(body.accountBlobQuota).toBeGreaterThan(0);
	});

	it("describeRepo accepts the handle", async () => {
		const res = await xrpc(`com.atproto.repo.describeRepo?repo=${env.HANDLE}`);
		expect(res.status).toBe(200);
		const body = (await res.json()) as { did: string };
		expect(body.did).toBe(env.DID);
	});

	it("listRepos paginates by cursor", async () => {
		const res = await xrpc(
			`com.atproto.sync.listRepos?limit=1&cursor=${env.DID}`,
		);
		const body = (await res.json()) as { repos: unknown[] };
		expect(body.repos).toEqual([]);
	});
});
