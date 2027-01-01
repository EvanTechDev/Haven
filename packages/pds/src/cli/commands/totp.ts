/**
 * TOTP two-factor management commands.
 *
 * Uses the existing non-standard com.atproto.server.*Totp XRPC methods.
 * `reset` is the operator recovery path for a lost authenticator: it
 * uses the static AUTH_TOKEN/session plus a password confirmation, never
 * a TOTP code.
 */
import { defineCommand } from "citty";
import * as p from "@clack/prompts";
import pc from "picocolors";
import { getVars } from "../utils/wrangler.js";
import { readDevVars } from "../utils/dotenv.js";
import { getTargetUrl } from "../utils/cli-helpers.js";

interface Context {
	baseUrl: string;
	authToken: string;
}

function loadContext(isDev: boolean): Context {
	const config = { ...readDevVars(), ...getVars() };
	let baseUrl: string;
	try {
		baseUrl = getTargetUrl(isDev, config.PDS_HOSTNAME);
	} catch (err) {
		console.error(
			pc.red("Error:"),
			err instanceof Error ? err.message : "Configuration error",
		);
		console.log(pc.dim("Run 'pds init' first to configure your PDS."));
		process.exit(1);
	}
	if (!config.AUTH_TOKEN) {
		console.error(
			pc.red("Error:"),
			"No AUTH_TOKEN found. Run 'pds init' first.",
		);
		process.exit(1);
	}
	return { baseUrl, authToken: config.AUTH_TOKEN };
}

async function xrpc<T>(
	ctx: Context,
	method: "GET" | "POST",
	nsid: string,
	body?: unknown,
): Promise<T> {
	const res = await fetch(new URL(`/xrpc/${nsid}`, ctx.baseUrl), {
		method,
		headers: {
			Authorization: `Bearer ${ctx.authToken}`,
			...(body !== undefined ? { "Content-Type": "application/json" } : {}),
		},
		...(body !== undefined ? { body: JSON.stringify(body) } : {}),
	});
	const text = await res.text();
	let data: unknown = {};
	try {
		data = text ? JSON.parse(text) : {};
	} catch {
		data = { message: text };
	}
	if (!res.ok) {
		const err = data as { error?: string; message?: string };
		throw new Error(
			`${nsid} failed (${res.status}): ${err.error ?? ""}${err.message ? ` — ${err.message}` : ""}`.trim(),
		);
	}
	return data as T;
}

const devArg = {
	dev: {
		type: "boolean" as const,
		description: "Target local development server instead of production",
		default: false,
	},
};

async function run(
	args: { dev?: boolean },
	fn: (ctx: Context) => Promise<void>,
) {
	try {
		await fn(loadContext(!!args.dev));
	} catch (err) {
		console.error(pc.red("Error:"), err instanceof Error ? err.message : err);
		process.exit(1);
	}
}

const setupCommand = defineCommand({
	meta: {
		name: "setup",
		description: "Begin TOTP enrollment and print the secret/URI",
	},
	args: { ...devArg },
	async run({ args }) {
		await run(args, async (ctx) => {
			const data = await xrpc<{ secret: string; otpauthUri: string }>(
				ctx,
				"POST",
				"com.atproto.server.setupTotp",
				{},
			);
			console.log(pc.bold("TOTP enrollment started (valid for 10 minutes)"));
			console.log(`  secret: ${data.secret}`);
			console.log(`  uri:    ${data.otpauthUri}`);
			console.log(
				pc.dim(
					"\nAdd this to your authenticator, then run: pds totp enable --code <6-digit-code>",
				),
			);
		});
	},
});

const enableCommand = defineCommand({
	meta: { name: "enable", description: "Confirm enrollment with a TOTP code" },
	args: {
		...devArg,
		code: { type: "string", description: "6-digit TOTP code", required: true },
	},
	async run({ args }) {
		await run(args, async (ctx) => {
			const data = await xrpc<{ enabled: boolean; backupCodes: string[] }>(
				ctx,
				"POST",
				"com.atproto.server.enableTotp",
				{ code: args.code },
			);
			console.log(pc.green("TOTP enabled."));
			console.log(pc.yellow("Backup codes (shown once; store them offline):"));
			for (const code of data.backupCodes) console.log(`  ${code}`);
		});
	},
});

const statusCommand = defineCommand({
	meta: { name: "status", description: "Show TOTP enrollment status" },
	args: { ...devArg },
	async run({ args }) {
		await run(args, async (ctx) => {
			const data = await xrpc<{
				enabled: boolean;
				backupCodesRemaining: number;
			}>(ctx, "GET", "com.atproto.server.getTotpStatus");
			console.log(`  enabled: ${data.enabled ? pc.green("yes") : "no"}`);
			console.log(`  backup codes remaining: ${data.backupCodesRemaining}`);
		});
	},
});

const disableCommand = defineCommand({
	meta: {
		name: "disable",
		description: "Disable TOTP (requires password and a factor)",
	},
	args: {
		...devArg,
		password: { type: "string", description: "Account password" },
		code: { type: "string", description: "TOTP or backup code" },
	},
	async run({ args }) {
		await run(args, async (ctx) => {
			let password = args.password;
			if (!password) {
				const value = await p.password({ message: "Account password:" });
				if (p.isCancel(value)) return p.cancel("Cancelled.");
				password = value;
			}
			let code = args.code;
			if (!code) {
				const value = await p.text({
					message: "TOTP or backup code:",
					validate: (v) => (v.trim() ? undefined : "Code is required"),
				});
				if (p.isCancel(value)) return p.cancel("Cancelled.");
				code = value.trim();
			}
			await xrpc(ctx, "POST", "com.atproto.server.disableTotp", {
				password,
				code,
			});
			console.log(pc.green("TOTP disabled."));
		});
	},
});

const resetCommand = defineCommand({
	meta: {
		name: "reset",
		description:
			"Operator recovery: clear TOTP using static/session auth plus password (single-user PDS)",
	},
	args: {
		...devArg,
		password: { type: "string", description: "Account password" },
	},
	async run({ args }) {
		await run(args, async (ctx) => {
			let password = args.password;
			if (!password) {
				const value = await p.password({ message: "Account password:" });
				if (p.isCancel(value)) return p.cancel("Cancelled.");
				password = value;
			}
			await xrpc(ctx, "POST", "gg.mk.experimental.adminResetTotp", {
				password,
			});
			console.log(
				pc.green("TOTP cleared. Store a new enrollment after signing in."),
			);
		});
	},
});

export const totpCommand = defineCommand({
	meta: { name: "totp", description: "Manage TOTP two-factor authentication" },
	subCommands: {
		setup: setupCommand,
		enable: enableCommand,
		status: statusCommand,
		disable: disableCommand,
		reset: resetCommand,
	},
});
