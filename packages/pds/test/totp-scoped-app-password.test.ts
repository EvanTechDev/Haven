import { describe, it, expect, afterAll } from "vitest";
import { env, worker } from "./helpers";
import {
	base32Encode,
	totpCodeForStep,
	totpStep,
	verifyTotpCode,
} from "../src/totp";

async function call(
	path: string,
	body?: unknown,
	token?: string,
	method = "POST",
): Promise<{ status: number; json: Record<string, unknown> }> {
	const res = await worker.fetch(
		new Request(`http://pds.test/xrpc/${path}`, {
			method,
			headers: {
				"Content-Type": "application/json",
				...(token ? { Authorization: `Bearer ${token}` } : {}),
			},
			...(body !== undefined ? { body: JSON.stringify(body) } : {}),
		}),
		env,
	);
	return {
		status: res.status,
		json: (await res.json().catch(() => ({}))) as Record<string, unknown>,
	};
}

async function login(extra: Record<string, unknown> = {}) {
	return call("com.atproto.server.createSession", {
		identifier: "alice.test",
		password: "test-password",
		...extra,
	});
}

describe("TOTP primitives", () => {
	it("matches RFC 4226 test vectors", async () => {
		// RFC 4226 secret "12345678901234567890", counters 0..2
		const secret = base32Encode(
			new TextEncoder().encode("12345678901234567890"),
		);
		expect(await totpCodeForStep(secret, 0)).toBe("755224");
		expect(await totpCodeForStep(secret, 1)).toBe("287082");
		expect(await totpCodeForStep(secret, 2)).toBe("359152");
	});

	it("verifies within ±1 step and rejects outside", async () => {
		const secret = base32Encode(
			new TextEncoder().encode("12345678901234567890"),
		);
		const now = 1_700_000_000_000;
		const step = totpStep(now);
		expect(
			await verifyTotpCode(secret, await totpCodeForStep(secret, step), now),
		).toBe(step);
		expect(
			await verifyTotpCode(
				secret,
				await totpCodeForStep(secret, step - 1),
				now,
			),
		).toBe(step - 1);
		expect(
			await verifyTotpCode(
				secret,
				await totpCodeForStep(secret, step + 5),
				now,
			),
		).toBeNull();
		expect(await verifyTotpCode(secret, "000000", now)).toBeNull();
	});
});

describe("TOTP enrollment and login enforcement", () => {
	let secret = "";
	let backupCodes: string[] = [];

	afterAll(async () => {
		// Always leave the shared test account without TOTP.
		const session = await login(
			backupCodes[1] ? { authFactorToken: backupCodes[1] } : {},
		);
		if (session.status === 200) {
			await call(
				"com.atproto.server.disableTotp",
				{ password: "test-password", code: backupCodes[2] },
				session.json.accessJwt as string,
			);
		}
	});

	it("enrolls, enforces on password login, exempts app passwords", async () => {
		const session = await login();
		expect(session.status).toBe(200);
		const token = session.json.accessJwt as string;

		const setup = await call("com.atproto.server.setupTotp", {}, token);
		expect(setup.status).toBe(200);
		secret = setup.json.secret as string;
		expect(setup.json.otpauthUri).toContain("otpauth://totp/");

		const step = totpStep(Date.now());
		const enable = await call(
			"com.atproto.server.enableTotp",
			{ code: await totpCodeForStep(secret, step) },
			token,
		);
		expect(enable.status).toBe(200);
		backupCodes = enable.json.backupCodes as string[];
		expect(backupCodes).toHaveLength(10);

		// No factor -> AuthFactorTokenRequired
		const noFactor = await login();
		expect(noFactor.status).toBe(401);
		expect(noFactor.json.error).toBe("AuthFactorTokenRequired");

		// Wrong factor -> InvalidAuthFactorToken
		const wrong = await login({ authFactorToken: "000000" });
		expect(wrong.status).toBe(401);
		expect(wrong.json.error).toBe("InvalidAuthFactorToken");

		// Enrollment code replay is refused (step already consumed)
		const replay = await login({
			authFactorToken: await totpCodeForStep(secret, step),
		});
		expect(replay.status).toBe(401);

		// Next step code works, then cannot be replayed
		const nextCode = await totpCodeForStep(secret, step + 1);
		const ok = await login({ totpCode: nextCode });
		expect(ok.status).toBe(200);
		const replay2 = await login({ authFactorToken: nextCode });
		expect(replay2.status).toBe(401);

		// Backup code works exactly once
		const backup = await login({ authFactorToken: backupCodes[0] });
		expect(backup.status).toBe(200);
		const backupReplay = await login({ authFactorToken: backupCodes[0] });
		expect(backupReplay.status).toBe(401);

		// App password login is exempt from the second factor
		const full = await login({ authFactorToken: backupCodes[1] });
		expect(full.status).toBe(200);
		const ap = await call(
			"com.atproto.server.createAppPassword",
			{ name: "totp-exempt" },
			full.json.accessJwt as string,
		);
		expect(ap.status).toBe(200);
		const apLogin = await call("com.atproto.server.createSession", {
			identifier: "alice.test",
			password: ap.json.password,
		});
		expect(apLogin.status).toBe(200);
		await call(
			"com.atproto.server.revokeAppPassword",
			{ name: "totp-exempt" },
			full.json.accessJwt as string,
		);

		// Disable requires password + factor, then login is plain again
		const disable = await call(
			"com.atproto.server.disableTotp",
			{ password: "test-password", code: backupCodes[2] },
			full.json.accessJwt as string,
		);
		expect(disable.status).toBe(200);
		backupCodes = [];
		expect((await login()).status).toBe(200);
	});
});

describe("Scoped app passwords", () => {
	it("limits repo writes to the granted collection", async () => {
		const session = await login();
		const token = session.json.accessJwt as string;

		const ap = await call(
			"com.atproto.server.createAppPassword",
			{
				name: "post-only",
				scope: "atproto repo:app.bsky.feed.post?action=create",
			},
			token,
		);
		expect(ap.status).toBe(200);
		expect(ap.json.scope).toContain("repo:app.bsky.feed.post");

		const list = await call(
			"com.atproto.server.listAppPasswords",
			undefined,
			token,
			"GET",
		);
		const listed = (list.json.passwords as Array<Record<string, unknown>>).find(
			(p) => p.name === "post-only",
		);
		expect(listed?.scope).toContain("repo:app.bsky.feed.post");

		const apLogin = await call("com.atproto.server.createSession", {
			identifier: "alice.test",
			password: ap.json.password,
		});
		expect(apLogin.status).toBe(200);
		const apToken = apLogin.json.accessJwt as string;

		// In-scope write works
		const post = await call(
			"com.atproto.repo.createRecord",
			{
				repo: apLogin.json.did,
				collection: "app.bsky.feed.post",
				record: {
					$type: "app.bsky.feed.post",
					text: "scoped hello",
					createdAt: new Date().toISOString(),
				},
			},
			apToken,
		);
		expect(post.status).toBe(200);

		// Out-of-scope collection is refused
		const like = await call(
			"com.atproto.repo.createRecord",
			{
				repo: apLogin.json.did,
				collection: "app.bsky.feed.like",
				record: {
					$type: "app.bsky.feed.like",
					subject: { uri: post.json.uri, cid: post.json.cid },
					createdAt: new Date().toISOString(),
				},
			},
			apToken,
		);
		expect(like.status).toBe(403);

		// Delete (not granted) is refused
		const del = await call(
			"com.atproto.repo.deleteRecord",
			{
				repo: apLogin.json.did,
				collection: "app.bsky.feed.post",
				rkey: (post.json.uri as string).split("/").pop(),
			},
			apToken,
		);
		expect(del.status).toBe(403);

		// Refresh preserves the scope restriction
		const refreshed = await call(
			"com.atproto.server.refreshSession",
			{},
			apLogin.json.refreshJwt as string,
		);
		expect(refreshed.status).toBe(200);
		const like2 = await call(
			"com.atproto.repo.createRecord",
			{
				repo: apLogin.json.did,
				collection: "app.bsky.feed.like",
				record: {
					$type: "app.bsky.feed.like",
					subject: { uri: post.json.uri, cid: post.json.cid },
					createdAt: new Date().toISOString(),
				},
			},
			refreshed.json.accessJwt as string,
		);
		expect(like2.status).toBe(403);

		await call(
			"com.atproto.server.revokeAppPassword",
			{ name: "post-only" },
			token,
		);
	});

	it("rejects malformed scope and scope without atproto", async () => {
		const session = await login();
		const token = session.json.accessJwt as string;
		const bad = await call(
			"com.atproto.server.createAppPassword",
			{ name: "bad-scope", scope: "repo:app.bsky.feed.post" },
			token,
		);
		expect(bad.status).toBe(400);
		const bad2 = await call(
			"com.atproto.server.createAppPassword",
			{ name: "bad-scope-2", scope: "atproto nonsense:thing" },
			token,
		);
		expect(bad2.status).toBe(400);
	});
});
