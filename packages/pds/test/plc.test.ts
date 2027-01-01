import { afterEach, describe, expect, it, vi } from "vitest";
import { Secp256k1Keypair } from "@atproto/crypto";
import { createPlcIdentity, submitPlcOperation, withHandle } from "../src/plc";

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
		const fetch = vi
			.spyOn(globalThis, "fetch")
			.mockResolvedValue(new Response(null, { status: 200 }));

		await submitPlcOperation(
			result.did,
			result.operation,
			"https://plc.example.com",
		);

		expect(fetch).toHaveBeenCalledWith(
			`https://plc.example.com/${encodeURIComponent(result.did)}`,
			expect.objectContaining({
				method: "POST",
				headers: { "Content-Type": "application/json" },
			}),
		);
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
		vi.spyOn(globalThis, "fetch").mockResolvedValue(
			new Response("rate limited", { status: 429 }),
		);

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
