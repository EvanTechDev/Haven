import { afterEach, describe, expect, it, vi } from "vitest";
import { env } from "./helpers";
import {
	createTenantAccount,
	createTenantAdminApp,
	resolveTenantAny,
} from "../src/tenant-admin";

const adminEnv = { ...env, ADMIN_TOKEN: "a".repeat(32) };
const adminHeaders = {
	Authorization: `Bearer ${"a".repeat(32)}`,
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

describe("PLC genesis retention", () => {
	afterEach(() => vi.unstubAllGlobals());

	it("retains the signed genesis op when PLC submission fails, exports and retries it", async () => {
		let plcUp = false;
		const submitted: string[] = [];
		vi.stubGlobal(
			"fetch",
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input);
				if (url.startsWith("https://plc.directory/")) {
					if (!plcUp) {
						// Cloudflare in front of plc.directory can answer
						// shared Worker egress IPs with a 200 block page;
						// that is not a submission and must not clear
						// the retained genesis operation.
						return new Response("<html>Attention Required!</html>", {
							status: 200,
						});
					}
					if (init?.method === "POST") {
						submitted.push(url);
						return new Response("OK");
					}
					if (submitted.length > 0) {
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
					return new Response("not found", { status: 404 });
				}
				throw new Error(`unexpected fetch ${url}`);
			}),
		);

		const invite = await makeInvite();
		const result = await createTenantAccount(adminEnv as never, {
			invite,
			handle: "genesis.example.com",
			password: "correct horse battery",
			activate: false,
		});
		expect(result.ok).toBe(false);
		if (result.ok) throw new Error("expected PLC failure");
		expect(result.status).toBe(502);
		const did = result.did!;
		expect(did).toMatch(/^did:plc:/);

		// Retained in the sealed config; recovery key is not.
		const tenant = await resolveTenantAny(adminEnv as never, did);
		expect(tenant?.config.plcGenesisOperation?.prev).toBeNull();
		expect(tenant?.config.plcGenesisOperation?.sig).toBeTruthy();
		expect(JSON.stringify(tenant?.config)).not.toContain(result.recoveryKey);

		// Export endpoint returns it.
		const app = createTenantAdminApp();
		const exported = await app.request(
			`/admin/accounts/plc-genesis?did=${encodeURIComponent(did)}`,
			{ headers: adminHeaders },
			adminEnv,
		);
		expect(exported.status).toBe(200);
		const exportedBody = (await exported.json()) as {
			operation: { sig: string };
		};
		expect(exportedBody.operation.sig).toBe(
			tenant?.config.plcGenesisOperation?.sig,
		);

		// Retry while PLC is still down: 502, still retained.
		const retryDown = await app.request(
			"/admin/accounts/retry-plc-genesis",
			{
				method: "POST",
				headers: adminHeaders,
				body: JSON.stringify({ did }),
			},
			adminEnv,
		);
		expect(retryDown.status).toBe(502);
		expect(
			(await resolveTenantAny(adminEnv as never, did))?.config
				.plcGenesisOperation,
		).toBeTruthy();

		// Retry once PLC recovers: submitted and cleared.
		plcUp = true;
		const retry = await app.request(
			"/admin/accounts/retry-plc-genesis",
			{
				method: "POST",
				headers: adminHeaders,
				body: JSON.stringify({ did }),
			},
			adminEnv,
		);
		expect(retry.status).toBe(200);
		expect(((await retry.json()) as { result: string }).result).toBe(
			"submitted",
		);
		expect(submitted).toEqual([
			`https://plc.directory/${encodeURIComponent(did)}`,
		]);
		expect(
			(await resolveTenantAny(adminEnv as never, did))?.config
				.plcGenesisOperation,
		).toBeUndefined();

		// Export after submission: nothing retained.
		const gone = await app.request(
			`/admin/accounts/plc-genesis?did=${encodeURIComponent(did)}`,
			{ headers: adminHeaders },
			adminEnv,
		);
		expect(gone.status).toBe(404);
	}, 60_000);

	it("treats a DID as published via Slingshot when plc.directory is blocked from the Worker", async () => {
		let externallyPublished = false;
		let handle = "";
		vi.stubGlobal(
			"fetch",
			vi.fn(async (input: RequestInfo | URL) => {
				const url = String(input);
				if (url.startsWith("https://plc.directory/")) {
					// Blocked egress: submissions and audit-log reads
					// alike get a 200 block page.
					return new Response("<html>Attention Required!</html>", {
						status: 200,
					});
				}
				if (url.startsWith("https://slingshot.microcosm.blue/")) {
					if (!externallyPublished) {
						return new Response("not found", { status: 404 });
					}
					const did = new URL(url).searchParams.get("identifier");
					return Response.json({
						did,
						handle,
						pds: "https://pds.test",
						signing_key: "zQ3shTestSigningKey",
					});
				}
				if (url.startsWith("https://cloudflare-dns.com/")) {
					const name = new URL(url).searchParams.get("name") ?? "";
					return Response.json({
						Answer: [
							{ name, type: 16, data: `"did=${externallyPublishedDid}"` },
						],
					});
				}
				throw new Error(`unexpected fetch ${url}`);
			}),
		);

		handle = "genesis2.example.com";
		const invite = await makeInvite();
		const result = await createTenantAccount(adminEnv as never, {
			invite,
			handle,
			password: "correct horse battery",
			activate: false,
		});
		expect(result.ok).toBe(false);
		if (result.ok) throw new Error("expected PLC failure");
		const did = result.did!;
		externallyPublishedDid = did;

		// Genesis submitted externally; plc.directory still blocked
		// from here, but Slingshot mirrors the published DID.
		externallyPublished = true;
		const app = createTenantAdminApp();
		const retry = await app.request(
			"/admin/accounts/retry-plc-genesis",
			{
				method: "POST",
				headers: adminHeaders,
				body: JSON.stringify({ did }),
			},
			adminEnv,
		);
		expect(retry.status).toBe(200);
		expect(((await retry.json()) as { result: string }).result).toBe(
			"already-published",
		);
		expect(
			(await resolveTenantAny(adminEnv as never, did))?.config
				.plcGenesisOperation,
		).toBeUndefined();

		const verify = await app.request(
			"/admin/accounts/verify-handle",
			{
				method: "POST",
				headers: adminHeaders,
				body: JSON.stringify({ did }),
			},
			adminEnv,
		);
		expect(verify.status).toBe(200);
		expect(((await verify.json()) as { active: boolean }).active).toBe(true);
	}, 60_000);
});

let externallyPublishedDid = "";
