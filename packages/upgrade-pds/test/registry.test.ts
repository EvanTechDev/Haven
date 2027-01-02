import { describe, expect, it } from "vitest";

import { resolveRegistryRelease } from "../src/registry.js";
import { jsonResponse, requestUrl } from "./helpers.js";

describe("resolveRegistryRelease", () => {
	it("resolves a dist-tag to a version, repository, and exact Haven dependencies", async () => {
		const requested: string[] = [];
		const fetcher: typeof fetch = async (input) => {
			requested.push(requestUrl(input).href);
			return jsonResponse({
				name: "@gethaven/pds",
				version: "0.19.0",
				repository: {
					type: "git",
					url: "git+https://github.com/ascorbic/cirrus.git",
					directory: "packages/pds",
				},
				dependencies: {
					"@gethaven/oauth-provider": "0.6.0",
					"@gethaven/spaces": "0.1.0",
					hono: "^4.11.3",
				},
			});
		};

		const release = await resolveRegistryRelease(
			"@gethaven/pds",
			"latest",
			fetcher,
		);

		expect(requested).toEqual([
			"https://registry.npmjs.org/@gethaven%2Fpds/latest",
		]);
		expect(release).toEqual({
			name: "@gethaven/pds",
			version: "0.19.0",
			repository: {
				owner: "ascorbic",
				repo: "cirrus",
				directory: "packages/pds",
			},
			cirrusDependencies: {
				"@gethaven/oauth-provider": "0.6.0",
				"@gethaven/spaces": "0.1.0",
			},
		});
	});

	it("ignores Haven dependencies that are not exact versions", async () => {
		const release = await resolveRegistryRelease(
			"@gethaven/pds",
			"0.2.0",
			async () =>
				jsonResponse({
					name: "@gethaven/pds",
					version: "0.2.0",
					dependencies: { "@gethaven/oauth-provider": "workspace:*" },
				}),
		);

		expect(release.cirrusDependencies).toEqual({});
		expect(release.repository).toBeUndefined();
	});

	it("reports a tag npm does not know", async () => {
		await expect(
			resolveRegistryRelease(
				"@gethaven/pds",
				"nope",
				async () =>
					new Response("not found", { status: 404, statusText: "Not Found" }),
			),
		).rejects.toThrow(
			"npm could not resolve @gethaven/pds@nope (404 Not Found).",
		);
	});

	it("rejects metadata for a different package", async () => {
		await expect(
			resolveRegistryRelease("@gethaven/pds", "latest", async () =>
				jsonResponse({ name: "other", version: "1.0.0" }),
			),
		).rejects.toThrow("npm returned invalid metadata");
	});
});
