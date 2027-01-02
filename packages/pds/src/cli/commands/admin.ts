/**
 * Multi-tenant admin commands. Wraps the /admin/* HTTP API with the
 * configured ADMIN_TOKEN (never ask for it on the command line if it can
 * be read from the environment or local config).
 */
import { defineCommand } from "citty";
import * as p from "@clack/prompts";
import pc from "picocolors";
import { getVars } from "../utils/wrangler.js";
import { readDevVars } from "../utils/dotenv.js";
import { getTargetUrl } from "../utils/cli-helpers.js";

interface AdminContext {
	baseUrl: string;
	adminToken?: string;
}

function loadContext(args: { dev?: boolean; token?: string }): AdminContext {
	const config: Record<string, string | undefined> = {
		...readDevVars(),
		...getVars(),
	};
	let baseUrl: string;
	try {
		baseUrl = getTargetUrl(!!args.dev, config.PDS_HOSTNAME);
	} catch (err) {
		console.error(
			pc.red("Error:"),
			err instanceof Error ? err.message : "Configuration error",
		);
		console.log(pc.dim("Run 'pds init' first to configure your PDS."));
		process.exit(1);
	}
	return {
		baseUrl,
		adminToken: args.token || process.env.ADMIN_TOKEN || config.ADMIN_TOKEN,
	};
}

async function adminFetch<T>(
	ctx: AdminContext,
	method: "GET" | "POST",
	path: string,
	options: { body?: unknown; requireAdmin?: boolean } = {},
): Promise<T> {
	const requireAdmin = options.requireAdmin !== false;
	if (requireAdmin && !ctx.adminToken) {
		throw new Error(
			"ADMIN_TOKEN is not set. Export ADMIN_TOKEN or pass --token. It is never stored by this CLI.",
		);
	}
	const headers: Record<string, string> = {};
	if (requireAdmin && ctx.adminToken) {
		headers.Authorization = `Bearer ${ctx.adminToken}`;
	}
	if (options.body !== undefined) headers["Content-Type"] = "application/json";
	const res = await fetch(new URL(path, ctx.baseUrl), {
		method,
		headers,
		...(options.body !== undefined
			? { body: JSON.stringify(options.body) }
			: {}),
	});
	const text = await res.text();
	let data: unknown = {};
	try {
		data = text ? JSON.parse(text) : {};
	} catch {
		data = { message: text };
	}
	if (!res.ok) {
		const body = data as { error?: string; message?: string };
		throw new Error(
			`${method} ${path} failed (${res.status}): ${body.error ?? ""}${body.message ? ` — ${body.message}` : ""}`.trim(),
		);
	}
	return data as T;
}

function printJSON(data: unknown) {
	console.log(JSON.stringify(data, null, 2));
}

const commonArgs = {
	dev: {
		type: "boolean" as const,
		description: "Target local development server instead of production",
		default: false,
	},
	token: {
		type: "string" as const,
		description: "Admin token (defaults to ADMIN_TOKEN env or local config)",
	},
};

async function runAdmin(
	args: Record<string, unknown> & { dev?: boolean; token?: string },
	fn: (ctx: AdminContext) => Promise<void>,
) {
	try {
		await fn(loadContext(args));
	} catch (err) {
		console.error(pc.red("Error:"), err instanceof Error ? err.message : err);
		process.exit(1);
	}
}

const inviteCommand = defineCommand({
	meta: { name: "invite", description: "Create an invite token" },
	args: {
		...commonArgs,
		did: { type: "string", description: "Restrict invite to a DID" },
		days: {
			type: "string",
			description: "Expiry in days (1-30, default 7)",
		},
		permanent: {
			type: "boolean",
			description: "Create a multi-use invite that never expires",
		},
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			const body: Record<string, unknown> = {};
			if (args.did) body.did = args.did;
			if (args.days) body.expiresInDays = Number(args.days);
			if (args.permanent) body.permanent = true;
			const data = await adminFetch<{
				invite: string;
				expiresAt: string | null;
				permanent?: boolean;
			}>(ctx, "POST", "/admin/invites", { body });
			console.log(pc.bold("Invite created"));
			console.log(
				`  expires: ${data.permanent ? "never (multi-use)" : data.expiresAt}`,
			);
			console.log(
				pc.yellow(
					data.permanent
						? "\nPermanent invite token (shown once, keep it secret):"
						: "\nOne-time invite token (shown once):",
				),
			);
			console.log(data.invite);
		});
	},
});

const accountsCommand = defineCommand({
	meta: { name: "accounts", description: "List tenant accounts" },
	args: { ...commonArgs },
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			const data = await adminFetch<{
				accounts: Array<{
					did: string;
					handle: string;
					enabled?: boolean | number;
					email?: string | null;
				}>;
			}>(ctx, "GET", "/admin/accounts");
			if (!data.accounts?.length) {
				console.log(pc.dim("No accounts."));
				return;
			}
			for (const account of data.accounts) {
				console.log(
					`${account.enabled ? pc.green("●") : pc.yellow("○")} ${pc.bold(account.handle || "?")}  ${pc.dim(account.did)}${account.email ? pc.dim(`  ${account.email}`) : ""}`,
				);
			}
		});
	},
});

async function promptPassword(provided?: string): Promise<string> {
	if (provided) return provided;
	const value = await p.password({
		message: "Password (12-1024 characters):",
		validate: (v) => {
			if ([...v].length < 12) return "Password must be at least 12 characters";
			if ([...v].length > 1024)
				return "Password must be at most 1024 characters";
		},
	});
	if (p.isCancel(value)) {
		p.cancel("Cancelled.");
		process.exit(0);
	}
	return value;
}

const createCommand = defineCommand({
	meta: {
		name: "create",
		description: "Create an inactive tenant account (invite-gated)",
	},
	args: {
		...commonArgs,
		invite: { type: "string", description: "Invite token", required: true },
		handle: { type: "string", description: "Handle", required: true },
		password: { type: "string", description: "Initial password" },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			const password = await promptPassword(args.password);
			const data = await adminFetch<Record<string, unknown>>(
				ctx,
				"POST",
				"/admin/accounts/create",
				{
					body: { invite: args.invite, handle: args.handle, password },
					requireAdmin: false,
				},
			);
			printJSON(data);
			if (data.recoveryKey) {
				console.log(
					pc.yellow(
						"\nSave recoveryKey now: it is returned once and not stored by the PDS.",
					),
				);
			}
		});
	},
});

const createDidWebCommand = defineCommand({
	meta: {
		name: "create-did-web",
		description: "Create a did:web tenant account",
	},
	args: {
		...commonArgs,
		invite: { type: "string", description: "Invite token", required: true },
		handle: { type: "string", description: "Domain/handle", required: true },
		password: { type: "string", description: "Initial password" },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			const password = await promptPassword(args.password);
			const data = await adminFetch(
				ctx,
				"POST",
				"/admin/accounts/create-did-web",
				{
					body: { invite: args.invite, handle: args.handle, password },
				},
			);
			printJSON(data);
		});
	},
});

const migrateCommand = defineCommand({
	meta: {
		name: "migrate",
		description: "Attach an existing did:plc account (invite-gated)",
	},
	args: {
		...commonArgs,
		invite: { type: "string", description: "Invite token", required: true },
		did: {
			type: "string",
			description: "Existing did:plc DID",
			required: true,
		},
		handle: { type: "string", description: "Handle", required: true },
		password: { type: "string", description: "Temporary password" },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			const password = await promptPassword(args.password);
			const data = await adminFetch<Record<string, unknown>>(
				ctx,
				"POST",
				"/admin/accounts/migrate",
				{
					body: {
						invite: args.invite,
						did: args.did,
						handle: args.handle,
						password,
					},
					requireAdmin: false,
				},
			);
			printJSON(data);
			if (data.authToken) {
				console.log(
					pc.yellow(
						"\nSave authToken now: it is returned once and not stored by the PDS.",
					),
				);
			}
		});
	},
});

const verifyHandleCommand = defineCommand({
	meta: {
		name: "verify-handle",
		description: "Verify DNS TXT and activate an account",
	},
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			printJSON(
				await adminFetch(ctx, "POST", "/admin/accounts/verify-handle", {
					body: { did: args.did },
				}),
			);
		});
	},
});

const resetPasswordCommand = defineCommand({
	meta: {
		name: "reset-password",
		description: "Reset a tenant account password",
	},
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
		password: { type: "string", description: "New password" },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			const password = await promptPassword(args.password);
			printJSON(
				await adminFetch(ctx, "POST", "/admin/accounts/reset-password", {
					body: { did: args.did, password },
				}),
			);
		});
	},
});

const resetTotpCommand = defineCommand({
	meta: {
		name: "reset-totp",
		description: "Disable TOTP for a tenant account",
	},
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			printJSON(
				await adminFetch(ctx, "POST", "/admin/accounts/reset-totp", {
					body: { did: args.did },
				}),
			);
		});
	},
});

const takedownCommand = defineCommand({
	meta: {
		name: "takedown",
		description: "Take down, suspend or restore an account",
	},
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
		status: {
			type: "string",
			description: "takendown | suspended | active",
			default: "takendown",
		},
		yes: { type: "boolean", description: "Skip confirmation", default: false },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			const status = args.status === "active" ? null : args.status;
			if (!args.yes) {
				const ok = await p.confirm({
					message: `Set status for ${args.did} to ${status ?? "active"}?`,
					initialValue: false,
				});
				if (p.isCancel(ok) || !ok) {
					p.cancel("Cancelled.");
					return;
				}
			}
			printJSON(
				await adminFetch(ctx, "POST", "/admin/accounts/takedown", {
					body: { did: args.did, status },
				}),
			);
		});
	},
});

const deleteCommand = defineCommand({
	meta: { name: "delete", description: "Permanently delete a tenant account" },
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
		yes: { type: "boolean", description: "Skip confirmation", default: false },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			if (!args.yes) {
				const typed = await p.text({
					message: `Type the DID to permanently delete ${args.did}:`,
					validate: (v) => (v === args.did ? undefined : "DID does not match"),
				});
				if (p.isCancel(typed)) {
					p.cancel("Cancelled.");
					return;
				}
			}
			printJSON(
				await adminFetch(ctx, "POST", "/admin/accounts/delete", {
					body: { did: args.did },
				}),
			);
		});
	},
});

const firehoseResetCommand = defineCommand({
	meta: {
		name: "firehose-reset",
		description: "Close all firehose WebSockets",
	},
	args: {
		...commonArgs,
		yes: { type: "boolean", description: "Skip confirmation", default: false },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			if (!args.yes) {
				const ok = await p.confirm({
					message: "Close all active firehose WebSockets?",
					initialValue: false,
				});
				if (p.isCancel(ok) || !ok) {
					p.cancel("Cancelled.");
					return;
				}
			}
			printJSON(
				await adminFetch(ctx, "POST", "/admin/firehose/reset", { body: {} }),
			);
		});
	},
});

const kemCommand = defineCommand({
	meta: { name: "kem", description: "Inspect a tenant's Spaces KEM key" },
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			printJSON(
				await adminFetch(
					ctx,
					"GET",
					`/admin/accounts/kem?did=${encodeURIComponent(args.did!)}`,
				),
			);
		});
	},
});

const publishKemCommand = defineCommand({
	meta: { name: "publish-kem", description: "Publish atproto_kem to PLC" },
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			printJSON(
				await adminFetch(ctx, "POST", "/admin/accounts/publish-kem", {
					body: { did: args.did },
				}),
			);
		});
	},
});

const updatePlcEndpointCommand = defineCommand({
	meta: {
		name: "update-plc-endpoint",
		description: "Update a tenant's PLC PDS endpoint",
	},
	args: {
		...commonArgs,
		did: { type: "string", description: "Account DID", required: true },
		endpoint: {
			type: "string",
			description: "New endpoint URL",
			required: true,
		},
	},
	async run({ args }) {
		await runAdmin(args, async (ctx) => {
			printJSON(
				await adminFetch(ctx, "POST", "/admin/accounts/update-plc-endpoint", {
					body: { did: args.did, endpoint: args.endpoint },
				}),
			);
		});
	},
});

export const adminCommand = defineCommand({
	meta: {
		name: "admin",
		description: "Manage a multi-tenant PDS (invites, accounts, firehose)",
	},
	subCommands: {
		invite: inviteCommand,
		accounts: accountsCommand,
		create: createCommand,
		"create-did-web": createDidWebCommand,
		migrate: migrateCommand,
		"verify-handle": verifyHandleCommand,
		"reset-password": resetPasswordCommand,
		"reset-totp": resetTotpCommand,
		takedown: takedownCommand,
		delete: deleteCommand,
		"firehose-reset": firehoseResetCommand,
		kem: kemCommand,
		"publish-kem": publishKemCommand,
		"update-plc-endpoint": updatePlcEndpointCommand,
	},
});
