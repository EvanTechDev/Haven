import { describe, expect, it } from "vitest";
import { env, worker } from "./helpers";
import type { PDSEnv } from "../src/types";

const SPA_HTML =
	'<!doctype html><html><head><title>Cirrus Console</title></head><body><div id="root"></div><script type="module" src="/admin/assets/index-test.js"></script></body></html>';

function envWithAssets(): PDSEnv {
	return {
		...env,
		ASSETS: {
			fetch: async (request: Request) => {
				const { pathname } = new URL(request.url);
				if (pathname === "/admin/index.html") {
					return new Response(SPA_HTML, {
						headers: { "Content-Type": "application/octet-stream" },
					});
				}
				if (pathname === "/admin/assets/index-test.js") {
					return new Response("console.log('admin')", {
						headers: { "Content-Type": "application/octet-stream" },
					});
				}
				return new Response("not found", { status: 404 });
			},
		} as unknown as Fetcher,
	};
}

describe("Admin dashboard", () => {
	it("serves the React SPA shell from the ASSETS binding", async () => {
		const res = await worker.fetch(
			new Request("http://pds.test/admin"),
			envWithAssets(),
		);
		expect(res.status).toBe(200);
		expect(res.headers.get("Content-Type")).toContain("text/html");
		expect(res.headers.get("Cache-Control")).toBe("no-store");
		const html = await res.text();
		expect(html).toContain("Cirrus Console");
		expect(html).not.toContain(env.ADMIN_TOKEN ?? "__missing_admin_token__");
		expect(html).not.toContain(env.AUTH_TOKEN);
	});

	it("serves hashed SPA assets with immutable caching", async () => {
		const res = await worker.fetch(
			new Request("http://pds.test/admin/assets/index-test.js"),
			envWithAssets(),
		);
		expect(res.status).toBe(200);
		expect(res.headers.get("Content-Type")).toContain("text/javascript");
		expect(res.headers.get("Cache-Control")).toContain("immutable");
	});

	it("404s the SPA when the ASSETS binding is not configured", async () => {
		const res = await worker.fetch(new Request("http://pds.test/admin"), env);
		expect(res.status).toBe(404);
	});

	it("returns a non-secret overview for single-user deployments", async () => {
		const res = await worker.fetch(
			new Request("http://pds.test/admin/overview"),
			env,
		);
		expect(res.status).toBe(200);
		expect(res.headers.get("Cache-Control")).toBe("no-store");
		const body = (await res.json()) as Record<string, unknown>;
		expect(body.multiTenant).toBe(false);
		expect(body.status).toBe("ok");
		expect(typeof body.version).toBe("string");
		expect(body.bindings).toMatchObject({ account: true });
		expect(JSON.stringify(body)).not.toContain(env.AUTH_TOKEN);
		expect(JSON.stringify(body)).not.toContain(env.SIGNING_KEY);
	});
});
