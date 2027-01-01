import { describe, expect, it } from "vitest";
import { env, worker } from "./helpers";

async function login(identifier = "alice.test", password = "test-password") {
	return worker.fetch(
		new Request("http://pds.test/xrpc/com.atproto.server.createSession", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ identifier, password }),
		}),
		env,
	);
}

describe("XRPC proxy Bearer authentication", () => {
	it("rejects a session token after logout/revocation", async () => {
		const sessionRes = await login();
		expect(sessionRes.status).toBe(200);
		const { accessJwt } = (await sessionRes.json()) as { accessJwt: string };

		const logout = await worker.fetch(
			new Request("http://pds.test/xrpc/com.atproto.server.deleteSession", {
				method: "POST",
				headers: { Authorization: `Bearer ${accessJwt}` },
			}),
			env,
		);
		expect(logout.status).toBe(200);

		const proxied = await worker.fetch(
			new Request(
				"http://pds.test/xrpc/app.bsky.feed.getTimeline?actor=alice.test",
				{ headers: { Authorization: `Bearer ${accessJwt}` } },
			),
			env,
		);
		expect(proxied.status).toBe(401);
		const body = (await proxied.json()) as { error?: string; message?: string };
		expect(body.error).toBe("AuthenticationRequired");
		expect(body.message).toContain("revoked");
	});

	it("rejects a scoped app-password session that lacks rpc scope for a proxied method", async () => {
		const create = await worker.fetch(
			new Request("http://pds.test/xrpc/com.atproto.server.createAppPassword", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Authorization: `Bearer ${env.AUTH_TOKEN}`,
				},
				body: JSON.stringify({
					name: "proxy-scope-test",
					scope: "atproto repo:app.bsky.feed.post?action=create",
				}),
			}),
			env,
		);
		expect(create.status).toBe(200);
		const { password } = (await create.json()) as { password: string };

		const apSession = await login("alice.test", password);
		expect(apSession.status).toBe(200);
		const { accessJwt } = (await apSession.json()) as { accessJwt: string };

		const proxied = await worker.fetch(
			new Request(
				"http://pds.test/xrpc/app.bsky.feed.getTimeline?actor=alice.test",
				{ headers: { Authorization: `Bearer ${accessJwt}` } },
			),
			env,
		);
		expect(proxied.status).toBe(403);
		const body = (await proxied.json()) as { error?: string };
		expect(body.error).toBe("InsufficientScope");
	});
});
