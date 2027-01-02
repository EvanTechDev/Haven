import { afterEach, describe, expect, it, vi } from "vitest";
import { Secp256k1Keypair } from "@atproto/crypto";
import {
	createPlcIdentity,
	getLatestPlcOperation,
	PlcDirectoryError,
	plcOperationCid,
	submitPlcOperation,
	withHandle,
} from "../src/plc";

afterEach(() => {
	vi.restoreAllMocks();
});

describe("createPlcIdentity", () => {
	it("creates a signed did:plc genesis operation", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const signingKey = await Secp256k1Keypair.create({ exportable: true });
		const signerDid = signer.did();
		const result = await createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signingKey.did(),
			rotationKeys: [signerDid],
			signer,
		});

		expect(result.did).toMatch(/^did:plc:[a-z2-7]{24}$/);
		expect(result.operation).toMatchObject({
			type: "plc_operation",
			prev: null,
			rotationKeys: [signerDid],
			verificationMethods: { atproto: signingKey.did() },
			alsoKnownAs: ["at://alice.example.com"],
			services: {
				atproto_pds: {
					type: "AtprotoPersonalDataServer",
					endpoint: "https://pds.example.com",
				},
			},
		});
		expect(result.operation.sig).toBeTruthy();
	});

	it("requires the genesis signer to be a rotation key", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const otherKey = await Secp256k1Keypair.create({ exportable: true });

		await expect(
			createPlcIdentity({
				handle: "alice.example.com",
				pdsEndpoint: "https://pds.example.com",
				signingKey: signer.did(),
				rotationKeys: [otherKey.did()],
				signer,
			}),
		).rejects.toThrow("The PLC operation signer must be a rotation key");
	});

	it("requires a valid handle and public HTTPS PDS endpoint", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const options = {
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signer.did(),
			rotationKeys: [signer.did()],
			signer,
		};

		await expect(
			createPlcIdentity({ ...options, handle: "not a handle" }),
		).rejects.toThrow("A valid handle is required");
		await expect(
			createPlcIdentity({ ...options, pdsEndpoint: "http://localhost" }),
		).rejects.toThrow("The PDS endpoint must use HTTPS");
	});

	it("submits the genesis operation without update-only If-Match", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const result = await createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signer.did(),
			rotationKeys: [signer.did()],
			signer,
		});
		const posts: Array<[string, RequestInit | undefined]> = [];
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
			const url = String(input);
			if (url.endsWith("/log/audit")) {
				return new Response("not found", { status: 404 });
			}
			if (url.startsWith("https://slingshot.microcosm.blue/")) {
				return new Response("not found", { status: 404 });
			}
			posts.push([url, init]);
			return new Response("OK");
		});

		await submitPlcOperation(
			result.did,
			result.operation,
			"https://plc.example.com",
		);

		expect(posts).toEqual([
			[
				`https://plc.example.com/${encodeURIComponent(result.did)}`,
				expect.objectContaining({
					method: "POST",
					headers: { "Content-Type": "application/json" },
				}),
			],
		]);
	});

	it("surfaces PLC directory rejections", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const result = await createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signer.did(),
			rotationKeys: [signer.did()],
			signer,
		});
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
			if (init?.method === "POST") {
				return new Response("rate limited", { status: 429 });
			}
			return new Response("not found", { status: 404 });
		});

		await expect(
			submitPlcOperation(
				result.did,
				result.operation,
				"https://plc.example.com",
			),
		).rejects.toThrow(
			"PLC directory rejected the operation (429): rate limited",
		);
	});

	it("is idempotent when the operation already landed (audit log)", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const result = await createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signer.did(),
			rotationKeys: [signer.did()],
			signer,
		});
		let posts = 0;
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
			const url = String(input);
			if (init?.method === "POST") {
				posts++;
				return new Response("error code: 525", { status: 525 });
			}
			if (url.endsWith("/log/audit")) {
				return Response.json([
					{
						did: result.did,
						operation: result.operation,
						cid: "bafytest",
						nullified: false,
						createdAt: new Date().toISOString(),
					},
				]);
			}
			return new Response("not found", { status: 404 });
		});

		await submitPlcOperation(
			result.did,
			result.operation,
			"https://plc.example.com",
		);
		expect(posts).toBe(0);
	});

	it("is idempotent via Slingshot when plc.directory is unreachable", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const signingKey = await Secp256k1Keypair.create({ exportable: true });
		const result = await createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signingKey.did(),
			rotationKeys: [signer.did()],
			signer,
		});
		let posts = 0;
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
			const url = String(input);
			if (init?.method === "POST") {
				posts++;
				return new Response("error code: 525", { status: 525 });
			}
			if (url.startsWith("https://slingshot.microcosm.blue/")) {
				return Response.json({
					did: result.did,
					// Slingshot lags handle re-verification after landing.
					handle: "handle.invalid",
					pds: "https://pds.example.com",
					signing_key: signingKey.did().replace("did:key:", ""),
				});
			}
			// plc.directory audit log behind the same 525 front.
			return new Response("error code: 525", { status: 525 });
		});

		await submitPlcOperation(
			result.did,
			result.operation,
			"https://plc.example.com",
		);
		expect(posts).toBe(0);
	});

	it("re-checks after forwarding fails and succeeds if it landed", async () => {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		const result = await createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signer.did(),
			rotationKeys: [signer.did()],
			signer,
		});
		let landed = false;
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
			const url = String(input);
			if (init?.method === "POST") {
				// Submitted out of band while forwarding 525s.
				landed = true;
				return new Response("error code: 525", { status: 525 });
			}
			if (url.endsWith("/log/audit") && landed) {
				return Response.json([
					{
						did: result.did,
						operation: result.operation,
						cid: "bafytest",
						nullified: false,
						createdAt: new Date().toISOString(),
					},
				]);
			}
			return new Response("not found", { status: 404 });
		});

		await submitPlcOperation(
			result.did,
			result.operation,
			"https://plc.example.com",
		);
	});
});

describe("submitPlcOperation failure classification", () => {
	async function identity() {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		return createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signer.did(),
			rotationKeys: [signer.did()],
			signer,
		});
	}

	it("marks 525 gateway failures transient so callers can retain the op", async () => {
		const result = await identity();
		vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) =>
			init?.method === "POST"
				? new Response("error code: 525", { status: 525 })
				: new Response("error code: 525", { status: 525 }),
		);
		const error = await submitPlcOperation(
			result.did,
			result.operation,
			"https://plc.example.com",
		).catch((e: unknown) => e);
		expect(error).toBeInstanceOf(PlcDirectoryError);
		expect((error as PlcDirectoryError).transient).toBe(true);
		expect((error as PlcDirectoryError).status).toBe(525);
	}, 30000);

	it("marks directory rejections non-transient", async () => {
		const result = await identity();
		vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) =>
			init?.method === "POST"
				? new Response("invalid signature", { status: 400 })
				: new Response("not found", { status: 404 }),
		);
		const error = await submitPlcOperation(
			result.did,
			result.operation,
			"https://plc.example.com",
		).catch((e: unknown) => e);
		expect(error).toBeInstanceOf(PlcDirectoryError);
		expect((error as PlcDirectoryError).transient).toBe(false);
		expect((error as PlcDirectoryError).status).toBe(400);
	});
});

describe("withHandle", () => {
	it("replaces the first at:// entry and keeps other entries", () => {
		expect(
			withHandle(
				["at://old.bsky.social", "https://example.com/me"],
				"new.example.com",
			),
		).toEqual(["at://new.example.com", "https://example.com/me"]);
	});

	it("adds the handle first when there is no at:// entry", () => {
		expect(withHandle(["https://example.com/me"], "new.example.com")).toEqual([
			"at://new.example.com",
			"https://example.com/me",
		]);
		expect(withHandle([], "new.example.com")).toEqual(["at://new.example.com"]);
	});

	it("drops a later copy of the handle", () => {
		expect(
			withHandle(
				["at://old.bsky.social", "at://new.example.com"],
				"new.example.com",
			),
		).toEqual(["at://new.example.com"]);
	});

	it("keeps later at:// entries that aren't the handle", () => {
		expect(
			withHandle(
				["at://old.bsky.social", "at://alias.example.com"],
				"new.example.com",
			),
		).toEqual(["at://new.example.com", "at://alias.example.com"]);
	});

	it("leaves the list unchanged when the handle is already first", () => {
		const current = ["at://new.example.com", "https://example.com/me"];
		expect(withHandle(current, "new.example.com")).toEqual(current);
	});
});

describe("getLatestPlcOperation", () => {
	async function identity() {
		const signer = await Secp256k1Keypair.create({ exportable: true });
		return createPlcIdentity({
			handle: "alice.example.com",
			pdsEndpoint: "https://pds.example.com",
			signingKey: signer.did(),
			rotationKeys: [signer.did()],
			signer,
		});
	}

	it("retries transient directory failures with a User-Agent", async () => {
		const result = await identity();
		const cid = await plcOperationCid(result.operation);
		let auditCalls = 0;
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
			const url = String(input);
			expect(url).toBe(`https://plc.example.com/${result.did}/log/audit`);
			expect((init?.headers as Record<string, string>)["user-agent"]).toContain(
				"Haven PDS",
			);
			auditCalls++;
			if (auditCalls === 1) {
				return new Response("error code: 525", { status: 525 });
			}
			return Response.json([
				{
					did: result.did,
					operation: result.operation,
					cid,
					nullified: false,
					createdAt: new Date().toISOString(),
				},
			]);
		});

		const latest = await getLatestPlcOperation(
			result.did,
			"https://plc.example.com",
		);
		expect(auditCalls).toBe(2);
		expect(latest?.cid).toBe(cid);
		expect(latest?.operation).toEqual(result.operation);
	});

	it("falls back to /log/last when the audit log is blocked", async () => {
		const result = await identity();
		vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
			const url = String(input);
			if (url.endsWith("/log/audit")) {
				// Cloudflare block page: 200, but not a log.
				return new Response("<html>Attention Required</html>", {
					status: 200,
					headers: { "content-type": "text/html" },
				});
			}
			expect(url).toBe(`https://plc.example.com/${result.did}/log/last`);
			return Response.json(result.operation);
		});

		const latest = await getLatestPlcOperation(
			result.did,
			"https://plc.example.com",
		);
		expect(latest?.operation).toEqual(result.operation);
		// CID computed locally must match what the directory reports.
		expect(latest?.cid).toBe(await plcOperationCid(result.operation));
		expect(latest?.cid).toMatch(/^bafyrei/);
	});

	it("returns null when the directory is unreachable", async () => {
		const result = await identity();
		vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
			throw new Error("network unreachable");
		});
		await expect(
			getLatestPlcOperation(result.did, "https://plc.example.com"),
		).resolves.toBeNull();
	});
});
