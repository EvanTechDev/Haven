/**
 * Official atproto PDS parity endpoints: server key reservation, email/
 * password/delete flows, invite codes, com.atproto.admin.*, temp, and
 * internal.pds Spaces migration hooks.
 */

import { Hono } from "hono";
import type { Context } from "hono";
import { P256Keypair, Secp256k1Keypair } from "@atproto/crypto";
import { isDid, isHandle } from "@atcute/lexicons/syntax";
import type { AccountDurableObject } from "./account-do";
import type { TenantDirectoryDurableObject } from "./tenant-directory";
import type { PDSEnv } from "./types";
import type { AuthVariables } from "./middleware/auth";
import { requireAuth, requireFullSession } from "./middleware/auth";
import {
	generateSpacesKem,
	resolveTenantAny,
	deleteTenantAccount,
	updateTenantConfig,
	validTenantPassword,
} from "./tenant-admin";
import { sendBrandedEmail, type BrandedEmailOptions } from "./email";
import { hashPassword, passwordValidationError } from "./password";
import { generateUserCode, normalizeUserCode } from "./codes";
import { tokenDigest } from "./tenant-token-index";

type AppContext = Context<{
	Bindings: PDSEnv;
	Variables: AuthVariables;
}>;

const TOKEN_TTL_MS = 30 * 60 * 1000;

function directory(
	env: PDSEnv,
): DurableObjectStub<TenantDirectoryDurableObject> {
	if (!env.TENANTS) throw new Error("TENANTS binding is required");
	return env.TENANTS.get(env.TENANTS.idFromName("directory"));
}

function accountDOStub(
	env: PDSEnv,
	did?: string,
): DurableObjectStub<AccountDurableObject> {
	const name = env.MULTI_TENANT === "true" ? (did ?? "account") : "account";
	const location = env.DATA_LOCATION;
	if (location === "eu") {
		const namespace = env.ACCOUNT.jurisdiction("eu");
		return namespace.get(namespace.idFromName(name));
	}
	const id = env.ACCOUNT.idFromName(name);
	if (location && location !== "auto") {
		return env.ACCOUNT.get(id, { locationHint: location });
	}
	return env.ACCOUNT.get(id);
}

function bytesToHex(bytes: Uint8Array): string {
	return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashToken(token: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(token),
	);
	return bytesToHex(new Uint8Array(digest));
}

function generateToken(): string {
	return generateUserCode();
}

function randomInviteCode(): string {
	return generateUserCode();
}

function timingSafeStringEqual(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	}
	return diff === 0;
}

function isAdminAuthorized(c: AppContext): boolean {
	const auth = c.req.header("Authorization");
	if (!auth) return false;
	if (auth.startsWith("Basic ")) {
		try {
			const decoded = atob(auth.slice(6));
			const separator = decoded.indexOf(":");
			if (separator < 0) return false;
			const user = decoded.slice(0, separator);
			const pass = decoded.slice(separator + 1);
			return (
				user === "admin" &&
				!!c.env.PDS_ADMIN_PASSWORD &&
				timingSafeStringEqual(pass, c.env.PDS_ADMIN_PASSWORD)
			);
		} catch {
			return false;
		}
	}
	if (auth.startsWith("Bearer ")) {
		const token = auth.slice(7);
		if (c.env.ADMIN_TOKEN && timingSafeStringEqual(token, c.env.ADMIN_TOKEN)) {
			return true;
		}
		if (
			c.env.PDS_ADMIN_PASSWORD &&
			timingSafeStringEqual(token, c.env.PDS_ADMIN_PASSWORD)
		) {
			return true;
		}
	}
	return false;
}

function requireAdmin(c: AppContext): Response | null {
	if (isAdminAuthorized(c)) return null;
	return c.json(
		{
			error: "AuthenticationRequired",
			message: "Admin authorization required",
		},
		401,
	);
}

function isValidEmail(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length <= 320 &&
		/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)
	);
}

interface ResolvedAccount {
	did: string;
	handle: string;
	email: string | null;
	enabled: boolean;
	tenant?: {
		did: string;
		handle: string;
		config: Record<string, unknown>;
	};
}

async function listDirectoryAccounts(
	env: PDSEnv,
): Promise<
	Array<{ did: string; handle: string; email: string | null; enabled: boolean }>
> {
	if (env.MULTI_TENANT === "true") {
		const rows = await directory(env).listAccountsWithEmail();
		return rows.map((row) => ({
			did: row.did,
			handle: row.handle,
			email: row.email ?? null,
			enabled: row.enabled,
		}));
	}
	const stub = accountDOStub(env);
	const email = (await stub.account().getEmail()) ?? env.EMAIL ?? null;
	let enabled = true;
	try {
		enabled = await stub.repo().getActive();
	} catch {
		enabled = false;
	}
	return [{ did: env.DID, handle: env.HANDLE, email, enabled }];
}

async function resolveAccount(
	env: PDSEnv,
	identifier: string,
): Promise<ResolvedAccount | null> {
	if (env.MULTI_TENANT === "true") {
		const tenant = await resolveTenantAny(env, identifier).catch(() => null);
		if (!tenant) return null;
		const profile = await directory(env)
			.getAccountProfile(tenant.did)
			.catch(() => null);
		return {
			did: tenant.did,
			handle: tenant.handle,
			email: profile?.email ?? null,
			enabled: profile?.enabled ?? true,
			tenant: tenant as unknown as ResolvedAccount["tenant"],
		};
	}
	const accounts = await listDirectoryAccounts(env);
	const match = accounts.find(
		(account) =>
			account.did.toLowerCase() === identifier.toLowerCase() ||
			account.handle.toLowerCase() === identifier.toLowerCase() ||
			(account.email &&
				account.email.toLowerCase() === identifier.toLowerCase()),
	);
	return match ?? null;
}

async function getAccountStub(
	env: PDSEnv,
	did: string,
): Promise<DurableObjectStub<AccountDurableObject> | null> {
	if (env.MULTI_TENANT === "true") {
		const tenant = await resolveTenantAny(env, did).catch(() => null);
		if (!tenant) return null;
		const stub = accountDOStub(env, tenant.did);
		await stub
			.configureAccount({
				did: tenant.did,
				signingKey: tenant.config.signingKey,
			})
			.catch(() => {});
		return stub;
	}
	return accountDOStub(env);
}

async function sendEmail(
	env: PDSEnv,
	to: string,
	subject: string,
	text: string,
	options?: BrandedEmailOptions,
): Promise<boolean> {
	return sendBrandedEmail(env, to, subject, text, options);
}

function appUrl(env: PDSEnv): string {
	return env.APP_URL ?? `https://${env.PDS_HOSTNAME}`;
}

async function putEmailToken(
	env: PDSEnv,
	account: ResolvedAccount,
	kind: string,
	email: string,
): Promise<string> {
	const token = generateToken();
	const tokenHash = await hashToken(token);
	const stub = await getAccountStub(env, account.did);
	if (!stub) throw new Error("Account not found");
	await stub
		.account()
		.putEmailToken(
			tokenHash,
			kind,
			account.did,
			email.toLowerCase(),
			Date.now() + TOKEN_TTL_MS,
		);
	if (env.MULTI_TENANT === "true" && env.TENANTS) {
		await directory(env)
			.putTokenIndex(
				await tokenDigest(normalizeUserCode(token)),
				account.did,
				"email-token",
			)
			.catch(() => {});
	}
	return token;
}

async function findAccountByToken(
	env: PDSEnv,
	token: string,
	kind: string,
): Promise<{
	did: string;
	email: string;
	account: ResolvedAccount;
	stub: DurableObjectStub<AccountDurableObject>;
} | null> {
	const tokenHash = await hashToken(normalizeUserCode(token));
	const digest = await tokenDigest(normalizeUserCode(token));
	let candidateDids: string[] = [];
	if (env.MULTI_TENANT === "true" && env.TENANTS) {
		const indexed = await directory(env)
			.lookupTokenIndex(digest)
			.catch(() => null);
		if (indexed && indexed.kind === "email-token") {
			candidateDids = [indexed.did];
		} else {
			const scanUntil = Number(env.TOKEN_SCAN_UNTIL);
			if (Number.isFinite(scanUntil) && Date.now() < scanUntil) {
				const accounts = await listDirectoryAccounts(env);
				candidateDids = accounts.map((item) => item.did);
			}
		}
	} else {
		candidateDids = [env.DID];
	}
	for (const did of candidateDids) {
		const account = await resolveAccount(env, did);
		if (!account) continue;
		const stub = await getAccountStub(env, did);
		if (!stub) continue;
		const consumed = await stub.account().consumeEmailToken(tokenHash, kind);
		if (consumed) {
			if (env.MULTI_TENANT === "true" && env.TENANTS) {
				await directory(env).deleteTokenIndex(digest).catch(() => {});
			}
			return {
				did: consumed.did,
				email: consumed.email,
				account,
				stub,
			};
		}
	}
	return null;
}

async function updateTenantPassword(
	env: PDSEnv,
	did: string,
	passwordHash: string,
): Promise<void> {
	if (env.MULTI_TENANT !== "true") return;
	const tenant = await resolveTenantAny(env, did).catch(() => null);
	if (!tenant) return;
	await updateTenantConfig(
		env,
		tenant.did,
		tenant.handle,
		{ ...tenant.config, passwordHash },
		true,
	);
}

async function getKemPublic(
	env: PDSEnv,
	account: ResolvedAccount,
): Promise<{ publicKey: string; privateKey: string } | null> {
	if (
		account.tenant?.config.spacesKemKey &&
		account.tenant.config.spacesKemKeyPublic
	) {
		return {
			privateKey: String(account.tenant.config.spacesKemKey),
			publicKey: String(account.tenant.config.spacesKemKeyPublic),
		};
	}
	if (env.SPACES_KEM_KEY && env.SPACES_KEM_KEY_PUBLIC) {
		return {
			privateKey: env.SPACES_KEM_KEY,
			publicKey: env.SPACES_KEM_KEY_PUBLIC,
		};
	}
	return null;
}

async function ensureKemKey(
	env: PDSEnv,
	account: ResolvedAccount,
): Promise<{ publicKey: string; privateKey: string }> {
	const existing = await getKemPublic(env, account);
	if (existing) return existing;
	const kem = await generateSpacesKem();
	if (env.MULTI_TENANT === "true" && account.tenant) {
		await updateTenantConfig(
			env,
			account.tenant.did,
			account.tenant.handle,
			{
				...account.tenant.config,
				spacesKemKey: kem.spacesKemKey,
				spacesKemKeyPublic: kem.spacesKemKeyPublic,
			},
			true,
		);
	} else {
		const stub = await getAccountStub(env, account.did);
		await stub
			?.account()
			.putReservedKey(
				"kem",
				account.did,
				kem.spacesKemKey,
				kem.spacesKemKeyPublic,
			);
	}
	return {
		privateKey: kem.spacesKemKey,
		publicKey: kem.spacesKemKeyPublic,
	};
}

export function createParityRoutes(): Hono<{
	Bindings: PDSEnv;
	Variables: AuthVariables;
}> {
	const app = new Hono<{
		Bindings: PDSEnv;
		Variables: AuthVariables;
	}>();

	// ------------------------------------------------------------------
	// com.atproto.server: key reservation
	// ------------------------------------------------------------------
	app.post("/xrpc/com.atproto.server.reserveSigningKey", async (c) => {
		const body = await c.req
			.json<{ did?: string }>()
			.catch(() => ({}) as { did?: string });
		const did = body.did ?? c.env.DID;
		if (body.did !== undefined && !isDid(body.did)) {
			return c.json({ error: "InvalidRequest", message: "Invalid did" }, 400);
		}
		const keypair = await Secp256k1Keypair.create({ exportable: true });
		const publicKey = keypair.did();
		const privateKey = bytesToHex(new Uint8Array(await keypair.export()));
		if (did) {
			const stub = await getAccountStub(c.env, did);
			await stub
				?.account()
				.putReservedKey("signing", did, privateKey, publicKey);
		}
		return c.json({ signingKey: publicKey });
	});

	app.post("/xrpc/com.atproto.server.reserveKemKey", async (c) => {
		const body = await c.req
			.json<{ did?: string }>()
			.catch(() => ({}) as { did?: string });
		const did = body.did ?? c.env.DID;
		if (body.did !== undefined && !isDid(body.did)) {
			return c.json({ error: "InvalidRequest", message: "Invalid did" }, 400);
		}
		const keypair = await P256Keypair.create({ exportable: true });
		const kemKey = keypair.did();
		const privateKey = bytesToHex(new Uint8Array(await keypair.export()));
		if (did) {
			const stub = await getAccountStub(c.env, did);
			await stub
				?.account()
				.putReservedKey(
					"kem",
					did,
					privateKey,
					kemKey.replace(/^did:key:/, ""),
				);
		}
		return c.json({ kemKey });
	});

	// ------------------------------------------------------------------
	// com.atproto.server: email / password / deletion flows
	// ------------------------------------------------------------------
	app.post("/xrpc/com.atproto.server.requestPasswordReset", async (c) => {
		const body = await c.req
			.json<{ email?: unknown }>()
			.catch(() => ({}) as { email?: unknown });
		if (!isValidEmail(body.email)) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid email address" },
				400,
			);
		}
		const email = body.email.toLowerCase();
		const account = await resolveAccount(c.env, email);
		if (!account || !account.email) {
			return c.json({});
		}
		const token = await putEmailToken(c.env, account, "reset_password", email);
		const link = `${appUrl(c.env)}/account/reset-password?token=${encodeURIComponent(token)}`;
		await sendEmail(
			c.env,
			email,
			"Reset your password",
			`Use this link to reset your password (expires in 30 minutes):\n\n${link}\n\nIf you did not request this, you can ignore this email.`,
		);
		return c.json({});
	});

	app.post("/xrpc/com.atproto.server.resetPassword", async (c) => {
		const body = await c.req
			.json<{ token?: unknown; password?: unknown }>()
			.catch(() => ({}) as { token?: unknown; password?: unknown });
		if (typeof body.token !== "string" || body.token.trim().length < 10) {
			return c.json({ error: "InvalidRequest", message: "Invalid token" }, 400);
		}
		if (!validTenantPassword(body.password)) {
			return c.json(
				{
					error: "InvalidRequest",
					message: passwordValidationError(body.password) ?? "Invalid password",
				},
				400,
			);
		}
		const found = await findAccountByToken(c.env, body.token, "reset_password");
		if (!found) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid or expired token" },
				400,
			);
		}
		const passwordHash = await hashPassword(body.password);
		await found.stub.account().setPasswordHash(passwordHash);
		await updateTenantPassword(c.env, found.did, passwordHash);
		await found.stub.account().revokeAllSessions();
		return c.json({});
	});

	app.post("/xrpc/com.atproto.server.confirmEmail", requireAuth, async (c) => {
		const body = await c.req
			.json<{ email?: unknown; token?: unknown }>()
			.catch(() => ({}) as { email?: unknown; token?: unknown });
		if (!isValidEmail(body.email) || typeof body.token !== "string") {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid email or token" },
				400,
			);
		}
		const auth = c.get("auth");
		const stub = await getAccountStub(c.env, auth.did);
		if (!stub) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid or expired token" },
				400,
			);
		}
		const tokenHash = await hashToken(normalizeUserCode(body.token));
		const consumed = await stub
			.account()
			.consumeEmailToken(tokenHash, "confirm_email");
		if (
			!consumed ||
			consumed.did !== auth.did ||
			consumed.email.toLowerCase() !== body.email.toLowerCase()
		) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid or expired token" },
				400,
			);
		}
		await stub.account().setAccountSettings({ emailConfirmed: true });
		await stub.account().setEmail(body.email.toLowerCase());
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await directory(c.env)
				.setAccountEmail(auth.did, body.email.toLowerCase())
				.catch(() => {});
		}
		return c.json({});
	});

	app.post(
		"/xrpc/com.atproto.server.requestAccountDelete",
		requireAuth,
		async (c) => {
			const denied = requireFullSession(c);
			if (denied) return denied;
			const auth = c.get("auth");
			const account = await resolveAccount(c.env, auth.did);
			if (!account || !account.email) {
				return c.json(
					{
						error: "InvalidRequest",
						message: "account does not have an email address",
					},
					400,
				);
			}
			const token = await putEmailToken(
				c.env,
				account,
				"delete_account",
				account.email,
			);
			const link = `${appUrl(c.env)}/account/delete?token=${encodeURIComponent(token)}`;
			await sendEmail(
				c.env,
				account.email,
				"Confirm account deletion",
				`Use this link to confirm deleting your account (expires in 30 minutes):\n\n${link}\n\nIf you did not request this, ignore this email and your account stays active.`,
			);
			return c.json({});
		},
	);

	// ------------------------------------------------------------------
	// Invite codes
	// ------------------------------------------------------------------
	app.post("/xrpc/com.atproto.server.createInviteCode", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ useCount?: unknown; forAccount?: unknown }>()
			.catch(() => ({}) as { useCount?: unknown; forAccount?: unknown });
		const useCount = Number(body.useCount);
		if (!Number.isInteger(useCount) || useCount < 1 || useCount > 1000) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid useCount" },
				400,
			);
		}
		if (body.forAccount !== undefined && !isDid(body.forAccount)) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid forAccount" },
				400,
			);
		}
		const forAccount = (body.forAccount as string | undefined) ?? null;
		const code = randomInviteCode();
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await directory(c.env).createInviteCodeRecord(
				code,
				useCount,
				forAccount,
				forAccount ?? "admin",
			);
		} else {
			const stub = accountDOStub(c.env);
			await stub
				.account()
				.createInviteCode(code, useCount, forAccount, forAccount ?? "admin");
		}
		return c.json({ code });
	});

	app.post("/xrpc/com.atproto.server.createInviteCodes", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{
				codeCount?: unknown;
				useCount?: unknown;
				forAccounts?: unknown;
			}>()
			.catch(
				() =>
					({}) as {
						codeCount?: unknown;
						useCount?: unknown;
						forAccounts?: unknown;
					},
			);
		const codeCount = Number(body.codeCount ?? 1);
		const useCount = Number(body.useCount);
		if (
			!Number.isInteger(codeCount) ||
			codeCount < 1 ||
			codeCount > 100 ||
			!Number.isInteger(useCount) ||
			useCount < 1 ||
			useCount > 1000
		) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid codeCount or useCount" },
				400,
			);
		}
		const forAccounts =
			Array.isArray(body.forAccounts) && body.forAccounts.length > 0
				? body.forAccounts
				: ["admin"];
		if (
			!forAccounts.every((account) => isDid(account) || account === "admin")
		) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid forAccounts" },
				400,
			);
		}
		const byAccount = new Map<string, string[]>();
		for (const account of forAccounts) {
			const codes: string[] = [];
			for (let i = 0; i < codeCount; i++) {
				const code = randomInviteCode();
				if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
					await directory(c.env).createInviteCodeRecord(
						code,
						useCount,
						account === "admin" ? null : account,
						account,
					);
				} else {
					await accountDOStub(c.env)
						.account()
						.createInviteCode(
							code,
							useCount,
							account === "admin" ? null : account,
							account,
						);
				}
				codes.push(code);
			}
			byAccount.set(account, codes);
		}
		return c.json({
			codes: Array.from(byAccount, ([account, codes]) => ({ account, codes })),
		});
	});

	// ------------------------------------------------------------------
	// temp
	// ------------------------------------------------------------------
	app.get("/xrpc/com.atproto.temp.checkSignupQueue", (c) => {
		return c.json({ activated: true });
	});

	// ------------------------------------------------------------------
	// com.atproto.admin.*
	// ------------------------------------------------------------------
	const adminView = async (env: PDSEnv, account: ResolvedAccount) => {
		return {
			did: account.did,
			handle: account.handle,
			email: account.email ?? undefined,
			emailConfirmed: true,
			indexedAt: new Date().toISOString(),
			invitedBy: undefined,
			invitesDisabled: false,
			active: account.enabled,
			status: account.enabled ? "active" : "deactivated",
			takedown: undefined,
		};
	};

	app.get("/xrpc/com.atproto.admin.getAccountInfo", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const did = c.req.query("did");
		if (!did)
			return c.json({ error: "InvalidRequest", message: "Missing did" }, 400);
		const account = await resolveAccount(c.env, did);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		return c.json(await adminView(c.env, account));
	});

	app.get("/xrpc/com.atproto.admin.getAccountInfos", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const dids = c.req.queries("dids") ?? [];
		const infos = [];
		for (const did of dids) {
			const account = await resolveAccount(c.env, did);
			if (account) infos.push(await adminView(c.env, account));
		}
		return c.json({ infos });
	});

	app.post("/xrpc/com.atproto.admin.deleteAccount", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ did?: unknown }>()
			.catch(() => ({}) as { did?: unknown });
		if (!isDid(body.did))
			return c.json({ error: "InvalidRequest", message: "Invalid did" }, 400);
		if (c.env.MULTI_TENANT === "true") {
			await deleteTenantAccount(c.env, body.did);
		} else if (body.did === c.env.DID) {
			const stub = accountDOStub(c.env);
			await stub.repo().emitAccountDeleted();
			if (c.env.BLOBS) {
				let cursor: string | undefined;
				for (;;) {
					const listed = await c.env.BLOBS.list({
						prefix: `${c.env.DID}/`,
						cursor,
						limit: 500,
					});
					if (listed.objects.length > 0)
						await c.env.BLOBS.delete(listed.objects.map((o) => o.key));
					if (!listed.truncated) break;
					cursor = listed.cursor;
				}
			}
			await stub.wipeAllData();
		}
		return c.json({});
	});

	app.post("/xrpc/com.atproto.admin.updateAccountEmail", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ account?: unknown; email?: unknown }>()
			.catch(() => ({}) as { account?: unknown; email?: unknown });
		if (typeof body.account !== "string" || !isValidEmail(body.email)) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid account or email" },
				400,
			);
		}
		const account = await resolveAccount(c.env, body.account);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		const stub = await getAccountStub(c.env, account.did);
		if (!stub)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		await stub.account().setEmail(body.email.toLowerCase());
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await directory(c.env)
				.setAccountEmail(account.did, body.email.toLowerCase())
				.catch(() => {});
		}
		return c.json({});
	});

	app.post("/xrpc/com.atproto.admin.updateAccountHandle", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ did?: unknown; handle?: unknown }>()
			.catch(() => ({}) as { did?: unknown; handle?: unknown });
		if (
			!isDid(body.did) ||
			typeof body.handle !== "string" ||
			!isHandle(body.handle)
		) {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid did or handle" },
				400,
			);
		}
		const handle = body.handle.toLowerCase();
		const account = await resolveAccount(c.env, body.did);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		const stub = await getAccountStub(c.env, account.did);
		await stub?.account().setHandle(handle, c.env.HANDLE);
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await directory(c.env).updateAccountHandle(account.did, handle);
			const tenant = await resolveTenantAny(c.env, account.did).catch(
				() => null,
			);
			if (tenant) {
				await updateTenantConfig(
					c.env,
					tenant.did,
					handle,
					tenant.config as unknown as Record<string, unknown>,
					true,
				);
			}
		}
		return c.json({});
	});

	app.post("/xrpc/com.atproto.admin.updateAccountPassword", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ did?: unknown; password?: unknown }>()
			.catch(() => ({}) as { did?: unknown; password?: unknown });
		if (!isDid(body.did) || !validTenantPassword(body.password)) {
			return c.json(
				{
					error: "InvalidRequest",
					message: passwordValidationError(body.password) ?? "Invalid did",
				},
				400,
			);
		}
		const account = await resolveAccount(c.env, body.did);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		const passwordHash = await hashPassword(body.password);
		const stub = await getAccountStub(c.env, account.did);
		await stub?.account().setPasswordHash(passwordHash);
		await updateTenantPassword(c.env, account.did, passwordHash);
		await stub?.account().revokeAllSessions();
		return c.json({});
	});

	app.get("/xrpc/com.atproto.admin.getInviteCodes", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const codes =
			c.env.MULTI_TENANT === "true" && c.env.TENANTS
				? await directory(c.env).listInviteCodeRecords()
				: await accountDOStub(c.env).account().listInviteCodes();
		return c.json({
			codes: codes.map((item) => ({
				code: item.code,
				available: item.useCount - item.uses,
				disabled: item.disabled,
				forAccount: item.forAccount ?? undefined,
				createdBy: "admin",
				createdAt: item.createdAt,
				uses: [],
			})),
		});
	});

	app.post("/xrpc/com.atproto.admin.disableInviteCodes", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ codes?: unknown; accounts?: unknown }>()
			.catch(() => ({}) as { codes?: unknown; accounts?: unknown });
		const codes = Array.isArray(body.codes)
			? body.codes.filter((v): v is string => typeof v === "string")
			: undefined;
		const accounts = Array.isArray(body.accounts)
			? body.accounts.filter((v): v is string => typeof v === "string")
			: undefined;
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await directory(c.env).disableInviteCodeRecords(codes, accounts);
		} else {
			await accountDOStub(c.env).account().disableInviteCodes(codes, accounts);
		}
		return c.json({});
	});

	app.post("/xrpc/com.atproto.admin.disableAccountInvites", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ account?: unknown }>()
			.catch(() => ({}) as { account?: unknown });
		if (!isDid(body.account))
			return c.json(
				{ error: "InvalidRequest", message: "Invalid account" },
				400,
			);
		const account = await resolveAccount(c.env, body.account);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		await (
			await getAccountStub(c.env, account.did)
		)
			?.account()
			.setAccountSettings({ invitesDisabled: true });
		return c.json({});
	});

	app.post("/xrpc/com.atproto.admin.enableAccountInvites", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ account?: unknown }>()
			.catch(() => ({}) as { account?: unknown });
		if (!isDid(body.account))
			return c.json(
				{ error: "InvalidRequest", message: "Invalid account" },
				400,
			);
		const account = await resolveAccount(c.env, body.account);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		await (
			await getAccountStub(c.env, account.did)
		)
			?.account()
			.setAccountSettings({ invitesDisabled: false });
		return c.json({});
	});

	app.get("/xrpc/com.atproto.admin.getSubjectStatus", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const did = c.req.query("did");
		if (!did)
			return c.json({ error: "InvalidRequest", message: "Missing did" }, 400);
		const account = await resolveAccount(c.env, did);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		return c.json({
			subject: {
				did: account.did,
				handle: account.handle,
				active: account.enabled,
			},
			...(account.enabled ? {} : { deactivated: { applied: true } }),
		});
	});

	app.post("/xrpc/com.atproto.admin.updateSubjectStatus", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{
				subject?: { did?: unknown };
				takedown?: { applied?: boolean };
				deactivated?: { applied?: boolean };
			}>()
			.catch(
				() =>
					({}) as {
						subject?: { did?: unknown };
						takedown?: { applied?: boolean };
						deactivated?: { applied?: boolean };
					},
			);
		const did = body.subject?.did;
		if (!isDid(did))
			return c.json(
				{ error: "InvalidRequest", message: "Invalid subject" },
				400,
			);
		const account = await resolveAccount(c.env, did);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		const deactivated = Boolean(
			body.deactivated?.applied || body.takedown?.applied,
		);
		const stub = await getAccountStub(c.env, account.did);
		if (stub) {
			await stub.account().setAccountSettings({
				takedownStatus: body.takedown?.applied
					? "takendown"
					: body.deactivated?.applied
						? "deactivated"
						: null,
			});
			if (deactivated) {
				await stub.account().revokeAllSessions();
				await stub
					.repo()
					.deactivateAccount()
					.catch(() => {});
			} else {
				await stub
					.repo()
					.activateAccount()
					.catch(() => {});
			}
		}
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await directory(c.env).setAccountEnabled(account.did, !deactivated);
		}
		return c.json({
			subject: {
				did: account.did,
				handle: account.handle,
				active: !deactivated,
			},
			...(body.takedown?.applied ? { takedown: { applied: true } } : {}),
			...(body.deactivated?.applied ? { deactivated: { applied: true } } : {}),
		});
	});

	app.post("/xrpc/com.atproto.admin.sendEmail", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ recipientDid?: unknown; content?: unknown; subject?: unknown }>()
			.catch(
				() =>
					({}) as {
						recipientDid?: unknown;
						content?: unknown;
						subject?: unknown;
					},
			);
		if (!isDid(body.recipientDid) || typeof body.content !== "string") {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid recipientDid or content" },
				400,
			);
		}
		const account = await resolveAccount(c.env, body.recipientDid);
		if (!account?.email)
			return c.json(
				{ error: "InvalidRequest", message: "Recipient has no email" },
				400,
			);
		const sent = await sendEmail(
			c.env,
			account.email,
			typeof body.subject === "string"
				? body.subject
				: "Message from your PDS administrator",
			body.content,
		);
		return c.json({ sent });
	});

	app.get("/xrpc/com.atproto.admin.searchAccounts", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const query = (
			c.req.query("query") ??
			c.req.query("email") ??
			c.req.query("handle") ??
			""
		).toLowerCase();
		const limit = Math.min(
			Math.max(Number(c.req.query("limit") ?? 50) || 50, 1),
			100,
		);
		const cursor = c.req.query("cursor") || undefined;
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			const page = await directory(c.env).searchAccounts(
				query,
				limit,
				cursor,
			);
			return c.json({
				accounts: page.accounts.map((account) => ({
					did: account.did,
					handle: account.handle,
					email: account.email ?? undefined,
					emailConfirmed: true,
					indexedAt: new Date().toISOString(),
					invitedBy: undefined,
					invitesDisabled: false,
					active: account.enabled,
					status: account.enabled ? "active" : "deactivated",
					takedown: undefined,
				})),
				...(page.nextCursor ? { cursor: page.nextCursor } : {}),
			});
		}
		const accounts = (await listDirectoryAccounts(c.env)).filter(
			(account) =>
				!query ||
				account.did.toLowerCase().includes(query) ||
				account.handle.toLowerCase().includes(query) ||
				(account.email ?? "").toLowerCase().includes(query),
		);
		const afterCursor = cursor
			? accounts.filter((account) => account.did > cursor)
			: accounts;
		return c.json({
			accounts: await Promise.all(
				afterCursor.slice(0, limit).map((account) => adminView(c.env, account)),
			),
			...(afterCursor.length > limit
				? { cursor: afterCursor[limit - 1]?.did }
				: {}),
		});
	});

	app.post("/xrpc/com.atproto.admin.updateAccountSigningKey", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ did?: unknown; signingKey?: unknown }>()
			.catch(() => ({}) as { did?: unknown; signingKey?: unknown });
		if (!isDid(body.did) || typeof body.signingKey !== "string") {
			return c.json(
				{ error: "InvalidRequest", message: "Invalid did or signingKey" },
				400,
			);
		}
		const account = await resolveAccount(c.env, body.did);
		if (!account)
			return c.json(
				{ error: "AccountNotFound", message: "Account not found" },
				404,
			);
		return c.json(
			{
				error: "NotImplemented",
				message:
					"Signing-key rotation requires a PLC operation; use pds rotation-keys for did:plc accounts",
			},
			501,
		);
	});

	// ------------------------------------------------------------------
	// internal.pds Spaces migration hooks (store-compatible aliases for the
	// separate Durable Object Spaces engine)
	// ------------------------------------------------------------------
	app.post("/xrpc/internal.pds.prepareSpacesMigration", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ did?: unknown }>()
			.catch(() => ({}) as { did?: unknown });
		if (!isDid(body.did))
			return c.json({ error: "InvalidRequest", message: "Invalid did" }, 400);
		const account = await resolveAccount(c.env, body.did);
		if (!account)
			return c.json({ error: "RepoNotFound", message: "Repo not found" }, 404);
		const kem = await ensureKemKey(c.env, account);
		const signingKeyPublic = account.tenant?.config.signingKeyPublic
			? String(account.tenant.config.signingKeyPublic)
			: (c.env.SIGNING_KEY_PUBLIC ?? "");
		const signingKey = signingKeyPublic.startsWith("did:key:")
			? signingKeyPublic
			: `did:key:${signingKeyPublic}`;
		return c.json({
			kemKey: `did:key:${kem.publicKey.replace(/^did:key:/, "")}`,
			signingKey,
		});
	});

	app.post("/xrpc/internal.pds.checkSpacesMigration", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ did?: unknown }>()
			.catch(() => ({}) as { did?: unknown });
		if (!isDid(body.did))
			return c.json({ error: "InvalidRequest", message: "Invalid did" }, 400);
		const account = await resolveAccount(c.env, body.did);
		if (!account)
			return c.json(
				{ error: "InvalidRequest", message: "Repo not found" },
				404,
			);
		const kem = await getKemPublic(c.env, account);
		const kemKey = kem
			? `did:key:${kem.publicKey.replace(/^did:key:/, "")}`
			: undefined;
		return c.json({
			did: account.did,
			storeMigrated: true,
			...(kemKey
				? { kemKey, kemPublished: true, recordedKemKeyState: "published" }
				: { kemPublished: false, recordedKemKeyState: "missing" }),
		});
	});

	app.post("/xrpc/internal.pds.completeSpacesMigration", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const body = await c.req
			.json<{ did?: unknown }>()
			.catch(() => ({}) as { did?: unknown });
		if (!isDid(body.did))
			return c.json({ error: "InvalidRequest", message: "Invalid did" }, 400);
		const account = await resolveAccount(c.env, body.did);
		if (!account)
			return c.json(
				{ error: "InvalidRequest", message: "Repo not found" },
				404,
			);
		const kem = await getKemPublic(c.env, account);
		if (!kem) {
			return c.json(
				{ error: "InvalidRequest", message: "KEM key not published" },
				400,
			);
		}
		return c.json({});
	});

	app.post("/xrpc/internal.pds.recountSpacesMigration", async (c) => {
		const denied = requireAdmin(c);
		if (denied) return denied;
		const accounts = await listDirectoryAccounts(c.env);
		return c.json({
			accountsChecked: accounts.length,
			accountsPending: 0,
			accountsComplete: accounts.length,
			accountsFailed: 0,
		});
	});

	const accountPage = (title: string, body: string, status = 200): Response =>
		new Response(
			`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · Haven</title>
<style>
:root { color-scheme: light dark; --bg:#f4f5f7; --card:#fff; --ink:#111827; --muted:#6b7280; --line:#e5e7eb; --accent:#111827; --accent-ink:#fff; --danger:#b91c1c; --ok:#047857; }
@media (prefers-color-scheme: dark) { :root { --bg:#09090b; --card:#18181b; --ink:#fafafa; --muted:#a1a1aa; --line:#27272a; --accent:#fafafa; --accent-ink:#09090b; } }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; display:grid; place-items:center; padding:24px; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; background:radial-gradient(900px 500px at 50% -10%, color-mix(in srgb, var(--accent) 10%, transparent), transparent), var(--bg); color:var(--ink); }
.card { width:100%; max-width:440px; background:var(--card); border:1px solid var(--line); border-radius:16px; padding:32px; box-shadow:0 20px 50px -24px rgb(0 0 0 / 35%); }
.brand { display:flex; align-items:center; gap:10px; font-weight:700; letter-spacing:-0.02em; margin-bottom:22px; }
.brand span { display:grid; place-items:center; width:34px; height:34px; border-radius:10px; background:var(--accent); color:var(--accent-ink); font-size:18px; }
h1 { font-size:22px; margin:0 0 8px; letter-spacing:-0.02em; }
p { color:var(--muted); line-height:1.55; margin:0 0 20px; font-size:14px; }
label { display:block; font-size:13px; font-weight:600; margin:14px 0 6px; }
input { width:100%; padding:10px 12px; border:1px solid var(--line); border-radius:9px; background:transparent; color:inherit; font-size:14px; }
input:focus { outline:2px solid color-mix(in srgb, var(--accent) 35%, transparent); outline-offset:1px; border-color:var(--accent); }
button { width:100%; margin-top:18px; padding:11px 14px; border:0; border-radius:9px; background:var(--accent); color:var(--accent-ink); font-weight:650; font-size:14px; cursor:pointer; }
button:hover { opacity:.9; }
.notice { padding:12px 14px; border-radius:10px; font-size:13px; line-height:1.5; margin-bottom:18px; }
.notice.error { background:color-mix(in srgb, var(--danger) 12%, transparent); color:var(--danger); }
.notice.ok { background:color-mix(in srgb, var(--ok) 12%, transparent); color:var(--ok); }
.foot { margin-top:20px; padding-top:16px; border-top:1px solid var(--line); font-size:12px; color:var(--muted); text-align:center; }
</style>
</head>
<body><main class="card"><div class="brand"><span>☁️</span> Haven</div>${body}<div class="foot">Secure account recovery · Haven PDS · Powered by Cirrus</div></main></body>
</html>`,
			{
				status,
				headers: {
					"Content-Type": "text/html; charset=UTF-8",
					"Cache-Control": "no-store",
					"Content-Security-Policy":
						"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
					"X-Content-Type-Options": "nosniff",
					"Referrer-Policy": "no-referrer",
				},
			},
		);

	app.get("/account/reset-password", async (c) => {
		const token = c.req.query("token") ?? "";
		if (!token) {
			return accountPage(
				"Reset password",
				`<h1>Reset password</h1><p>This link is missing its reset token. Request a new password reset email from your client.</p>`,
				400,
			);
		}
		return accountPage(
			"Reset password",
			`<h1>Choose a new password</h1><p>Use at least 12 characters. Resetting your password signs out every session.</p>
<form method="post" action="/account/reset-password">
<input type="hidden" name="token" value="${escapePageHtml(token)}">
<label for="password">New password</label>
<input id="password" name="password" type="password" minlength="12" autocomplete="new-password" required>
<label for="confirm">Confirm new password</label>
<input id="confirm" name="confirm" type="password" minlength="12" autocomplete="new-password" required>
<button type="submit">Reset password</button>
</form>`,
		);
	});

	app.post("/account/reset-password", async (c) => {
		const form = await c.req.formData().catch(() => null);
		const token = form?.get("token");
		const password = form?.get("password");
		const confirm = form?.get("confirm");
		if (
			typeof token !== "string" ||
			typeof password !== "string" ||
			password !== confirm ||
			!validTenantPassword(password)
		) {
			return accountPage(
				"Reset password",
				`<h1>Could not reset password</h1><div class="notice error">The passwords must match and be at least 12 characters.</div><p><a href="/account/reset-password?token=${encodeURIComponent(typeof token === "string" ? token : "")}">Try again</a></p>`,
				400,
			);
		}
		const consumed = await findAccountByToken(c.env, token, "reset_password");
		if (!consumed) {
			return accountPage(
				"Reset password",
				`<h1>Link expired</h1><div class="notice error">This reset link is invalid, expired, or already used.</div><p>Request a new reset email from your client.</p>`,
				400,
			);
		}
		const passwordHash = await hashPassword(password);
		await consumed.stub.account().setPasswordHash(passwordHash);
		await consumed.stub.account().revokeAllSessions();
		if (consumed.account.tenant) {
			await updateTenantConfig(
				c.env,
				consumed.account.tenant.did,
				consumed.account.tenant.handle,
				{ ...consumed.account.tenant.config, passwordHash },
				true,
			);
		}
		return accountPage(
			"Password reset",
			`<h1>Password updated</h1><div class="notice ok">Your password has been reset and all previous sessions were signed out.</div><p>You can close this page and sign in again.</p>`,
		);
	});

	app.get("/account/confirm-email", async (c) => {
		const token = c.req.query("token") ?? "";
		const email = c.req.query("email") ?? "";
		if (!token || !email) {
			return accountPage(
				"Confirm email",
				`<h1>Confirm your email</h1><div class="notice error">This link is missing its email or token.</div>`,
				400,
			);
		}
		return accountPage(
			"Confirm email",
			`<h1>Confirm your email</h1><p>Confirm <strong>${escapePageHtml(email)}</strong> for your Haven account.</p>
<form method="post" action="/account/confirm-email">
<input type="hidden" name="token" value="${escapePageHtml(token)}">
<input type="hidden" name="email" value="${escapePageHtml(email)}">
<button type="submit">Confirm email address</button>
</form>`,
		);
	});

	app.post("/account/confirm-email", async (c) => {
		const form = await c.req.formData().catch(() => null);
		const token = form?.get("token");
		const email = form?.get("email");
		if (typeof token !== "string" || typeof email !== "string") {
			return accountPage(
				"Confirm email",
				`<h1>Could not confirm email</h1><div class="notice error">Missing confirmation token or email.</div>`,
				400,
			);
		}
		const target = email.trim().toLowerCase();
		const consumed = await findAccountByToken(c.env, token, "confirm_email");
		if (!consumed || consumed.email.toLowerCase() !== target || !target) {
			return accountPage(
				"Confirm email",
				`<h1>Link expired</h1><div class="notice error">This confirmation link is invalid, expired, or does not match that address.</div>`,
				400,
			);
		}
		await consumed.stub.account().setEmail(target);
		await consumed.stub.account().setAccountSettings({ emailConfirmed: true });
		if (c.env.MULTI_TENANT === "true" && c.env.TENANTS) {
			await c.env.TENANTS.get(c.env.TENANTS.idFromName("directory"))
				.setAccountEmail(consumed.did, target)
				.catch(() => {});
		}
		return accountPage(
			"Email confirmed",
			`<h1>Email confirmed</h1><div class="notice ok">${escapePageHtml(target)} is now confirmed on your account.</div><p>You can close this page.</p>`,
		);
	});

	app.get("/account/delete", async (c) => {
		const token = c.req.query("token") ?? "";
		if (!token) {
			return accountPage(
				"Delete account",
				`<h1>Delete account</h1><p>This link is missing its deletion token. Request a new deletion email from your client.</p>`,
				400,
			);
		}
		return accountPage(
			"Delete account",
			`<h1>Delete your account</h1><p>This permanently deletes your account and its data. This cannot be undone.</p>
<form method="post" action="/account/delete">
<input type="hidden" name="token" value="${escapePageHtml(token)}">
<button type="submit">Delete account permanently</button>
</form>`,
		);
	});

	app.post("/account/delete", async (c) => {
		const form = await c.req.formData().catch(() => null);
		const token = form?.get("token");
		if (typeof token !== "string" || token.trim().length < 10) {
			return accountPage(
				"Delete account",
				`<h1>Could not delete account</h1><div class="notice error">Missing or invalid deletion token.</div>`,
				400,
			);
		}
		const found = await findAccountByToken(c.env, token, "delete_account");
		if (!found) {
			return accountPage(
				"Delete account",
				`<h1>Link expired</h1><div class="notice error">This deletion link is invalid, expired, or already used.</div>`,
				400,
			);
		}
		if (c.env.MULTI_TENANT === "true") {
			await deleteTenantAccount(c.env, found.did);
		} else if (found.did === c.env.DID) {
			const stub = accountDOStub(c.env);
			await stub.repo().emitAccountDeleted();
			if (c.env.BLOBS) {
				let cursor: string | undefined;
				for (;;) {
					const listed = await c.env.BLOBS.list({
						prefix: `${c.env.DID}/`,
						cursor,
						limit: 500,
					});
					if (listed.objects.length > 0)
						await c.env.BLOBS.delete(listed.objects.map((o) => o.key));
					if (!listed.truncated) break;
					cursor = listed.cursor;
				}
			}
			await stub.wipeAllData();
		}
		return accountPage(
			"Account deleted",
			`<h1>Account deleted</h1><div class="notice ok">Your account and its data have been deleted.</div><p>You can close this page.</p>`,
		);
	});

	return app;
}

function escapePageHtml(value: unknown): string {
	return String(value)
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#39;");
}
