import { describe, expect, it } from "vitest";
import { env, worker } from "./helpers";

describe("Admin dashboard", () => {
	it("serves the static shell with strict security headers and no inline script", async () => {
		const res = await worker.fetch(new Request("http://pds.test/admin"), env);
		expect(res.status).toBe(200);
		expect(res.headers.get("Content-Type")).toContain("text/html");
		const csp = res.headers.get("Content-Security-Policy") ?? "";
		expect(csp).toContain("default-src 'none'");
		expect(csp).toContain("script-src 'self'");
		expect(csp).toContain("frame-ancestors 'none'");
		expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
		expect(res.headers.get("Cache-Control")).toBe("no-store");
		const html = await res.text();
		expect(html).toContain('src="/admin/assets/app.js"');
		expect(html).toContain('href="/admin/assets/style.css"');
		expect(html).not.toContain("<script>");
		expect(html).not.toContain(env.ADMIN_TOKEN ?? "__missing_admin_token__");
		expect(html).not.toContain(env.AUTH_TOKEN);
	});

	it("serves JS and CSS assets with the right content types", async () => {
		const js = await worker.fetch(
			new Request("http://pds.test/admin/assets/app.js"),
			env,
		);
		expect(js.status).toBe(200);
		expect(js.headers.get("Content-Type")).toContain("text/javascript");
		const jsText = await js.text();
		expect(jsText).toContain("/admin/overview");
		expect(jsText).not.toContain(env.AUTH_TOKEN);

		const css = await worker.fetch(
			new Request("http://pds.test/admin/assets/style.css"),
			env,
		);
		expect(css.status).toBe(200);
		expect(css.headers.get("Content-Type")).toContain("text/css");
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
