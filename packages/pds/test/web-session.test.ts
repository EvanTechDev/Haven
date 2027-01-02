import { describe, expect, it } from "vitest";
import { env } from "./helpers";
import {
	createWebSession,
	rememberedAccounts,
	revokeWebSession,
	selectRememberedAccount,
} from "../src/web-session";

function requestWithCookie(cookie: string): Request {
	return new Request("https://pds.example.com/oauth/authorize", {
		headers: { Cookie: cookie.split(";")[0]! },
	});
}

describe("web sessions", () => {
	it("remembers accounts for 7 days and supports switching/revoking", async () => {
		const bare = new Request("https://pds.example.com/");
		const cookie1 = await createWebSession(
			env,
			bare,
			"did:plc:webone",
			"one.example.com",
		);
		expect(cookie1).toContain("HttpOnly");
		expect(cookie1).toContain("Secure");
		expect(cookie1).toContain("SameSite=Lax");
		expect(cookie1).toContain(`Max-Age=${7 * 24 * 60 * 60}`);

		const req1 = requestWithCookie(cookie1!);
		let accounts = await rememberedAccounts(env, req1);
		expect(accounts.map((a) => a.did)).toEqual(["did:plc:webone"]);

		// Second account remembered ahead of the first.
		const cookie2 = await createWebSession(
			env,
			req1,
			"did:plc:webtwo",
			"two.example.com",
		);
		const req2 = requestWithCookie(cookie2!);
		accounts = await rememberedAccounts(env, req2);
		expect(accounts.map((a) => a.did)).toEqual([
			"did:plc:webtwo",
			"did:plc:webone",
		]);

		// Switching moves the chosen account to the front.
		const cookie3 = await selectRememberedAccount(env, req2, "did:plc:webone");
		accounts = await rememberedAccounts(env, requestWithCookie(cookie3!));
		expect(accounts[0]?.did).toBe("did:plc:webone");

		// Revoking removes it server-side: the old cookie no longer works.
		await revokeWebSession(env, req2, "did:plc:webone");
		accounts = await rememberedAccounts(env, req2);
		expect(accounts.map((a) => a.did)).toEqual(["did:plc:webtwo"]);
	});
});
