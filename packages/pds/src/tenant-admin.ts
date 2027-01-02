import { Hono } from "hono";
import {
	P256Keypair,
	Secp256k1Keypair,
	verifySignature,
} from "@atproto/crypto";
import { isDid, isHandle } from "@atcute/lexicons/syntax";
import type { PDSEnv } from "./types";
import type { TenantDirectoryDurableObject } from "./tenant-directory";
import {
	isLegacySealedData,
	openTenantData,
	sealTenantData,
} from "./tenant-crypto";
import { validateClaimableHandle } from "./handle-policy";
import { unindexOAuthTokens } from "./tenant-token-index";
import {
	createPlcIdentity,
	getLatestPlcOperation,
	plcOperationCid,
	signOperation,
	submitPlcOperation,
	type PlcAuditLog,
	type SignedPlcOperation,
} from "./plc";
import { tokenDigest } from "./tenant-token-index";
import { generateUserCode, hashUserCode, normalizeUserCode } from "./codes";
import {
	invalidateDidDocumentCache,
	PlcFallbackDidDocumentResolver,
	resolveViaSlingshot,
} from "./plc-fallback-resolver";
import {
	hashPassword,
	passwordValidationError,
	validPassword,
} from "./password";

export { tokenDigest };

function directory(
	env: PDSEnv,
): DurableObjectStub<TenantDirectoryDurableObject> {
	if (!env.TENANTS) throw new Error("TENANTS binding is required");
	return env.TENANTS.get(env.TENANTS.idFromName("directory"));
}

function secureToken(): string {
	return Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) =>
		byte.toString(16).padStart(2, "0"),
	).join("");
}

export function isAdmin(request: Request, env: PDSEnv): boolean {
	const token = request.headers.get("Authorization")?.replace(/^Bearer /, "");
	if (!token || !env.ADMIN_TOKEN || token.length !== env.ADMIN_TOKEN.length) {
		return false;
	}
	let difference = 0;
	for (let index = 0; index < token.length; index++) {
		difference |= token.charCodeAt(index) ^ env.ADMIN_TOKEN.charCodeAt(index);
	}
	return difference === 0;
}

export async function generateSpacesKem(): Promise<{
	spacesKemKey: string;
	spacesKemKeyPublic: string;
}> {
	const keypair = await P256Keypair.create({ exportable: true });
	return {
		spacesKemKey: Buffer.from(await keypair.export()).toString("hex"),
		spacesKemKeyPublic: keypair.did().replace("did:key:", ""),
	};
}

export type CreateTenantResult =
	| {
			ok: true;
			did: string;
			handle: string;
			recoveryKey: string;
			jwtSecret: string;
			signingKey: string;
	  }
	| {
			ok: false;
			status: 400 | 403 | 409 | 502 | 503;
			error: string;
			message: string;
			did?: string;
			handle?: string;
			recoveryKey?: string;
			operation?: unknown;
	  };

/**
 * Shared invited-account creation for the admin API and the standard
 * com.atproto.server.createAccount endpoint.
 *
 * The recovery key is returned to the caller exactly once and is never
 * stored. The signed genesis operation is stored in the sealed tenant
 * config until PLC submission succeeds, so a failed submission (e.g.
 * plc.directory unreachable from the Worker) can be retried or exported
 * by an administrator instead of stranding the disabled account. If
 * submission fails the account is stored disabled and the operation is
 * also returned so it can be submitted from elsewhere; the account can
 * then be activated by handle verification.
 */
export async function createTenantAccount(
	env: PDSEnv,
	input: {
		invite: string;
		handle: string;
		password: string;
		activate: boolean;
		email?: string;
	},
): Promise<CreateTenantResult> {
	if (!env.ACCOUNT_ENCRYPTION_KEY) {
		return {
			ok: false,
			status: 503,
			error: "ServerConfigurationError",
			message: "ACCOUNT_ENCRYPTION_KEY is not configured",
		};
	}
	const tenants = directory(env);
	const inviteHash = await tokenDigest(normalizeUserCode(input.invite));
	const invite = await tenants.getInvite(inviteHash);
	let officialInviteCode = false;
	if (!invite) {
		// Fall back to official-protocol invite codes created through
		// com.atproto.admin.createInviteCode(s).
		const codes = await tenants.listInviteCodeRecords();
		officialInviteCode = codes.some(
			(record) =>
				record.code === normalizeUserCode(input.invite) &&
				!record.disabled &&
				record.uses < record.useCount,
		);
		if (!officialInviteCode) {
			return {
				ok: false,
				status: 403,
				error: "InvalidInviteCode",
				message: "Invite code is invalid or expired",
			};
		}
	}
	if (invite && (invite.used || invite.expiresAt <= Date.now())) {
		return {
			ok: false,
			status: 403,
			error: "InvalidInviteCode",
			message: "Invite code is invalid or expired",
		};
	}
	if (invite?.did) {
		return {
			ok: false,
			status: 400,
			error: "UnsupportedAccountType",
			message: "This invite is restricted to migrating an existing DID.",
		};
	}
	const handle = input.handle.toLowerCase();
	const claimError = validateClaimableHandle(env, handle);
	if (claimError) {
		return {
			ok: false,
			status: 400,
			error: "InvalidHandle",
			message: claimError,
		};
	}
	if (await tenants.getAccountAny(handle)) {
		return {
			ok: false,
			status: 409,
			error: "HandleNotAvailable",
			message: "Handle is already taken",
		};
	}
	const [signingKeypair, recoveryKeypair] = await Promise.all([
		Secp256k1Keypair.create({ exportable: true }),
		Secp256k1Keypair.create({ exportable: true }),
	]);
	const signingKey = Buffer.from(await signingKeypair.export()).toString("hex");
	const recoveryKey = Buffer.from(await recoveryKeypair.export()).toString(
		"hex",
	);
	const kem = await generateSpacesKem();
	const identity = await createPlcIdentity({
		handle,
		pdsEndpoint: `https://${env.PDS_HOSTNAME}`,
		signingKey: signingKeypair.did(),
		rotationKeys: [recoveryKeypair.did(), signingKeypair.did()],
		signer: recoveryKeypair,
		kemKey: `did:key:${kem.spacesKemKeyPublic}`,
	});
	const account = {
		did: identity.did,
		handle,
		signingKey,
		signingKeyPublic: signingKeypair.did().replace("did:key:", ""),
		jwtSecret: secureToken(),
		authToken: secureToken(),
		passwordHash: await hashPassword(input.password),
		enabled: true,
		plcGenesisOperation: identity.operation,
		...kem,
	};
	const sealedAccount = await sealTenantData(
		env.ACCOUNT_ENCRYPTION_KEY,
		JSON.stringify(account),
		account.did,
	);
	const created = officialInviteCode
		? await tenants.consumeInviteCodeAndPutAccount(
				normalizeUserCode(input.invite),
				account.did,
				account.handle,
				sealedAccount,
				input.email ?? null,
				false,
			)
		: await tenants.consumeInviteAndPutAccount(
				inviteHash,
				account.did,
				account.handle,
				sealedAccount,
				input.email ?? null,
				false,
			);
	if (created !== "created") {
		return created === "handle-taken"
			? {
					ok: false,
					status: 409,
					error: "HandleNotAvailable",
					message: "Handle is already taken",
				}
			: {
					ok: false,
					status: 403,
					error: "InvalidInviteCode",
					message: "Invite code is invalid or expired",
				};
	}
	try {
		await submitPlcOperation(identity.did, identity.operation);
		// Only drop the retained genesis once the DID actually
		// resolves on the directory; a submission that looked
		// successful but never landed must stay retryable.
		if (!(await plcPublishedState(identity.did)).published) {
			throw new Error("PLC directory did not confirm the genesis operation");
		}
	} catch (error) {
		console.error("PLC submit failed:", error);
		return {
			ok: false,
			status: 502,
			error: "PlcSubmitFailed",
			message:
				"PLC directory submission failed; account stored disabled with the signed genesis operation retained. Retry via POST /admin/accounts/retry-plc-genesis or submit the returned operation, add the handle TXT record, then verify the handle to activate.",
			did: identity.did,
			handle,
			recoveryKey,
			operation: identity.operation,
		};
	}
	await clearStoredPlcGenesis(env, identity.did).catch((error) =>
		console.error("Clearing stored PLC genesis failed:", error),
	);
	if (input.activate) {
		await tenants.setAccountEnabled(identity.did, true);
	}
	return {
		ok: true,
		did: identity.did,
		handle,
		recoveryKey,
		jwtSecret: account.jwtSecret,
		signingKey,
	};
}

/**
 * Create a did:web tenant. The handle is the domain itself
 * (did:web:<handle>); the DID document is served at
 * https://<handle>/.well-known/did.json when that host routes to this
 * Worker. No PLC submission and no recovery key: control of the
 * domain is the identity root.
 */
export async function createDidWebTenant(
	env: PDSEnv,
	input: { invite: string; handle: string; password: string },
): Promise<CreateTenantResult> {
	if (!env.ACCOUNT_ENCRYPTION_KEY) {
		return {
			ok: false,
			status: 503,
			error: "ServerConfigurationError",
			message: "ACCOUNT_ENCRYPTION_KEY is not configured",
		};
	}
	const handle = input.handle.toLowerCase();
	if (handle === env.PDS_HOSTNAME.toLowerCase()) {
		return {
			ok: false,
			status: 400,
			error: "InvalidHandle",
			message: "Handle is reserved",
		};
	}
	const did = `did:web:${handle}`;
	const tenants = directory(env);
	const inviteHash = await tokenDigest(normalizeUserCode(input.invite));
	const invite = await tenants.getInvite(inviteHash);
	if (!invite || invite.used || invite.expiresAt <= Date.now()) {
		return {
			ok: false,
			status: 403,
			error: "InvalidInviteCode",
			message: "Invite code is invalid or expired",
		};
	}
	if (await tenants.getAccountAny(handle)) {
		return {
			ok: false,
			status: 409,
			error: "HandleNotAvailable",
			message: "Handle is already taken",
		};
	}
	const signingKeypair = await Secp256k1Keypair.create({ exportable: true });
	const signingKey = Buffer.from(await signingKeypair.export()).toString("hex");
	const account = {
		did,
		handle,
		signingKey,
		signingKeyPublic: signingKeypair.did().replace("did:key:", ""),
		jwtSecret: secureToken(),
		authToken: secureToken(),
		passwordHash: await hashPassword(input.password),
		enabled: true,
		...(await generateSpacesKem()),
	};
	const created = await tenants.consumeInviteAndPutAccount(
		inviteHash,
		did,
		handle,
		await sealTenantData(
			env.ACCOUNT_ENCRYPTION_KEY,
			JSON.stringify(account),
			did,
		),
		null,
		true,
	);
	if (created !== "created") {
		return created === "handle-taken"
			? {
					ok: false,
					status: 409,
					error: "HandleNotAvailable",
					message: "Handle is already taken",
				}
			: {
					ok: false,
					status: 403,
					error: "InvalidInviteCode",
					message: "Invite code is invalid or expired",
				};
	}
	return {
		ok: true,
		did,
		handle,
		recoveryKey: "",
		jwtSecret: account.jwtSecret,
		signingKey,
	};
}

/**
 * Verify the service-auth JWT an inbound migration presents to
 * createAccount. The token is minted by the account's current PDS via
 * getServiceAuth (aud = this PDS's did:web, lxm bound to
 * com.atproto.server.createAccount) and signed with the DID's current
 * #atproto key, so a valid signature proves control of the existing
 * identity. Resolution uses the PLC fallback resolver because Worker
 * egress to plc.directory is regularly blocked.
 *
 * The document is always resolved with noCache, and a failed
 * verification clears the isolate cache and retries once against a
 * freshly resolved document: during repeated migration attempts the
 * account's #atproto key may have rotated since this isolate cached
 * the document (1h TTL), and verifying against the stale key fails
 * with a misleading "Invalid service JWT signature".
 *
 * Signature semantics: an ES256K JWS signature is raw r||s over
 * SHA-256(signingInput). @atproto/crypto's verifySignature hashes
 * the data with SHA-256 itself and verifies the compact signature,
 * so the raw signing input and the raw 64-byte signature are passed
 * through unchanged — no pre-hashing, no DER conversion.
 */
export async function verifyMigrationServiceJwt(
	env: PDSEnv,
	token: string,
	expectedDid: string,
): Promise<void> {
	const parts = token.split(".");
	if (parts.length !== 3) throw new Error("Malformed service JWT");
	const decode = (part: string) =>
		JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<
			string,
			unknown
		>;
	let header: Record<string, unknown>;
	let payload: Record<string, unknown>;
	try {
		header = decode(parts[0]!);
		payload = decode(parts[1]!);
	} catch {
		throw new Error("Malformed service JWT");
	}
	if (header.alg !== "ES256K") {
		throw new Error(`Unsupported service JWT alg: ${String(header.alg)}`);
	}
	if (payload.iss !== expectedDid) {
		throw new Error("Service JWT issuer does not match the migrating DID");
	}
	const expectedAud = `did:web:${env.PDS_HOSTNAME}`;
	if (payload.aud !== expectedAud) {
		throw new Error(`Service JWT audience must be ${expectedAud}`);
	}
	if (payload.lxm !== "com.atproto.server.createAccount") {
		throw new Error(
			"Service JWT is not bound to com.atproto.server.createAccount",
		);
	}
	const now = Math.floor(Date.now() / 1000);
	if (typeof payload.exp !== "number" || payload.exp < now - 5) {
		throw new Error("Service JWT expired");
	}
	if (typeof payload.iat === "number" && payload.iat > now + 300) {
		throw new Error("Service JWT issued in the future");
	}
	const resolver = new PlcFallbackDidDocumentResolver();
	const signingInput = new Uint8Array(
		Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"),
	);
	const signature = new Uint8Array(Buffer.from(parts[2]!, "base64url"));
	for (let attempt = 0; attempt < 2; attempt++) {
		if (attempt > 0) invalidateDidDocumentCache(expectedDid);
		let doc;
		try {
			doc = await resolver.resolve(expectedDid as `did:plc:${string}`, {
				noCache: true,
			});
		} catch (error) {
			// A failed re-resolution on the retry must not mask the
			// signature failure that triggered it.
			if (attempt === 0) throw error;
			break;
		}
		const method = (doc.verificationMethod ?? []).find(
			(entry) =>
				entry.id === "#atproto" || entry.id === `${expectedDid}#atproto`,
		);
		if (!method?.publicKeyMultibase) {
			if (attempt === 0) continue;
			throw new Error(`No #atproto key in DID document for ${expectedDid}`);
		}
		const valid = await verifySignature(
			`did:key:${method.publicKeyMultibase}`,
			signingInput,
			signature,
			{ allowMalleableSig: true },
		).catch(() => false);
		if (valid) return;
	}
	throw new Error("Invalid service JWT signature");
}

/**
 * Bind an existing DID to this PDS for inbound migration (official
 * createAccount-with-did semantics). No new DID is generated and no
 * genesis operation is submitted: the tenant is created
 * migrationPending (repo deactivated) so the client can importRepo,
 * move the PLC identity, then activateAccount. Caller must have
 * verified the migration service JWT for `did` first.
 */
export async function createMigratedTenantAccount(
	env: PDSEnv,
	input: {
		invite: string;
		did: string;
		handle: string;
		password: string;
		email?: string;
	},
): Promise<CreateTenantResult> {
	if (!env.ACCOUNT_ENCRYPTION_KEY) {
		return {
			ok: false,
			status: 503,
			error: "ServerConfigurationError",
			message: "ACCOUNT_ENCRYPTION_KEY is not configured",
		};
	}
	const tenants = directory(env);
	const inviteHash = await tokenDigest(normalizeUserCode(input.invite));
	const invite = await tenants.getInvite(inviteHash);
	let officialInviteCode = false;
	if (!invite) {
		const codes = await tenants.listInviteCodeRecords();
		officialInviteCode = codes.some(
			(record) =>
				record.code === normalizeUserCode(input.invite) &&
				!record.disabled &&
				record.uses < record.useCount,
		);
		if (!officialInviteCode) {
			return {
				ok: false,
				status: 403,
				error: "InvalidInviteCode",
				message: "Invite code is invalid or expired",
			};
		}
	}
	if (invite && (invite.used || invite.expiresAt <= Date.now())) {
		return {
			ok: false,
			status: 403,
			error: "InvalidInviteCode",
			message: "Invite code is invalid or expired",
		};
	}
	if (invite?.did && invite.did !== input.did) {
		return {
			ok: false,
			status: 403,
			error: "InvalidInviteCode",
			message: "Invite code is restricted to a different DID",
		};
	}
	const handle = input.handle.toLowerCase();
	const claimError = validateClaimableHandle(env, handle);
	if (claimError) {
		return {
			ok: false,
			status: 400,
			error: "InvalidHandle",
			message: claimError,
		};
	}
	if (await tenants.getAccountAny(input.did)) {
		return {
			ok: false,
			status: 409,
			error: "AccountAlreadyExists",
			message: "Account already exists on this PDS",
		};
	}
	if (await tenants.getAccountAny(handle)) {
		return {
			ok: false,
			status: 409,
			error: "HandleNotAvailable",
			message: "Handle is already taken",
		};
	}
	const signingKeypair = await Secp256k1Keypair.create({ exportable: true });
	const signingKey = Buffer.from(await signingKeypair.export()).toString("hex");
	const account = {
		did: input.did,
		handle,
		signingKey,
		signingKeyPublic: signingKeypair.did().replace("did:key:", ""),
		jwtSecret: secureToken(),
		authToken: secureToken(),
		passwordHash: await hashPassword(input.password),
		enabled: true,
		migrationPending: true,
		...(await generateSpacesKem()),
	};
	const sealedAccount = await sealTenantData(
		env.ACCOUNT_ENCRYPTION_KEY,
		JSON.stringify(account),
		account.did,
	);
	// Directory row stays enabled so the migration session can resolve
	// the tenant; migrationPending forces the repo itself deactivated
	// (INITIAL_ACTIVE=false) until activateAccount completes the move.
	const created = officialInviteCode
		? await tenants.consumeInviteCodeAndPutAccount(
				normalizeUserCode(input.invite),
				account.did,
				account.handle,
				sealedAccount,
				input.email ?? null,
				true,
			)
		: await tenants.consumeInviteAndPutAccount(
				inviteHash,
				account.did,
				account.handle,
				sealedAccount,
				input.email ?? null,
				true,
			);
	if (created !== "created") {
		return created === "handle-taken"
			? {
					ok: false,
					status: 409,
					error: "HandleNotAvailable",
					message: "Handle is already taken",
				}
			: {
					ok: false,
					status: 403,
					error: "InvalidInviteCode",
					message: "Invite code is invalid or expired",
				};
	}
	return {
		ok: true,
		did: account.did,
		handle,
		recoveryKey: "",
		jwtSecret: account.jwtSecret,
		signingKey,
	};
}

export function validTenantPassword(password: unknown): password is string {
	return validPassword(password);
}

/** Drop the retained genesis operation once PLC has the DID. */
export async function clearStoredPlcGenesis(
	env: PDSEnv,
	did: string,
): Promise<void> {
	const tenant = await resolveTenantAny(env, did);
	if (!tenant?.config.plcGenesisOperation) return;
	const { plcGenesisOperation: _done, ...config } = tenant.config;
	await updateTenantConfig(
		env,
		tenant.did,
		tenant.handle,
		config,
		tenant.config.enabled,
	);
}

/** Retain a signed PLC update whose submission failed, for retry/export. */
export async function storePendingPlcOperation(
	env: PDSEnv,
	did: string,
	operation: SignedPlcOperation,
): Promise<void> {
	const tenant = await resolveTenantAny(env, did);
	if (!tenant) return;
	await updateTenantConfig(
		env,
		tenant.did,
		tenant.handle,
		{ ...tenant.config, pendingPlcOperation: operation } as Record<
			string,
			unknown
		>,
		tenant.config.enabled,
	);
}

/** Drop the retained PLC update once PLC has it. */
export async function clearPendingPlcOperation(
	env: PDSEnv,
	did: string,
): Promise<void> {
	const tenant = await resolveTenantAny(env, did);
	if (!tenant?.config.pendingPlcOperation) return;
	const { pendingPlcOperation: _done, ...config } = tenant.config;
	await updateTenantConfig(
		env,
		tenant.did,
		tenant.handle,
		config,
		tenant.config.enabled,
	);
}

/**
 * Cache the latest landed PLC operation in the tenant config. Every
 * path that observes or lands an operation (fetching the audit log,
 * submitting an update, an admin importing state fetched elsewhere)
 * records it here, so a later signPlcOperation still has the prev
 * CID and rotation keys when plc.directory is blocked from the
 * Worker. A stale cache only risks the directory rejecting the next
 * submission on prev mismatch, which the retained-operation retry
 * already handles; it never signs anything the keys don't allow.
 */
export async function storeLastPlcOperation(
	env: PDSEnv,
	did: string,
	operation: SignedPlcOperation,
	cid?: string,
): Promise<void> {
	const tenant = await resolveTenantAny(env, did);
	if (!tenant) return;
	const entry = { cid: cid ?? (await plcOperationCid(operation)), operation };
	if (tenant.config.lastPlcOperation?.cid === entry.cid) return;
	await updateTenantConfig(
		env,
		tenant.did,
		tenant.handle,
		{ ...tenant.config, lastPlcOperation: entry } as Record<string, unknown>,
		tenant.config.enabled,
	);
}

/**
 * Latest PLC operation for a hosted account: plc.directory first
 * (retrying, see getLatestPlcOperation), caching what it returns;
 * the cached operation when the directory is unreachable. Null only
 * when neither source has ever seen the DID's state.
 */
export async function resolveLatestPlcOperation(
	env: PDSEnv,
	did: string,
): Promise<PlcAuditLog | null> {
	const latest = await getLatestPlcOperation(did).catch(() => null);
	if (latest?.operation.type === "plc_operation") {
		await storeLastPlcOperation(env, did, latest.operation, latest.cid).catch(
			() => {},
		);
		return latest;
	}
	if (latest) return latest;
	const tenant = await resolveTenantAny(env, did).catch(() => null);
	const cached = tenant?.config.lastPlcOperation;
	if (!cached) return null;
	return {
		did,
		operation: cached.operation,
		cid: cached.cid,
		nullified: false,
		createdAt: "",
	};
}

/**
 * The PDS endpoint PLC currently publishes for a DID, or null when the
 * DID cannot be confirmed published. Worker egress to plc.directory
 * is regularly blocked (429/525, 200 block pages), so an audit-log
 * fetch failing does not mean the DID is unpublished: fall back to
 * the Slingshot mini-doc, which mirrors PLC state. A did:plc is
 * derived from its genesis operation, so the DID resolving at all
 * proves that operation landed.
 */
export async function plcPublishedState(
	did: string,
): Promise<{ published: boolean; endpoint: string | null }> {
	const latest = await getLatestPlcOperation(did).catch(() => null);
	if (latest) {
		return {
			published: latest.operation.type === "plc_operation",
			endpoint:
				latest.operation.type === "plc_operation"
					? (latest.operation.services?.atproto_pds?.endpoint ?? null)
					: null,
		};
	}
	try {
		const doc = await resolveViaSlingshot(did);
		const service = doc.service?.find(
			(entry) =>
				entry.id === "#atproto_pds" || entry.id === `${did}#atproto_pds`,
		);
		return {
			published: true,
			endpoint:
				typeof service?.serviceEndpoint === "string"
					? service.serviceEndpoint
					: null,
		};
	} catch {
		return { published: false, endpoint: null };
	}
}

/**
 * Ensure the tenant's genesis operation reached plc.directory.
 * No-op when the DID already resolves there or no operation was
 * retained (migrated / did:web accounts). Throws when a retained
 * operation still cannot be submitted.
 */
export async function ensurePlcGenesisSubmitted(
	env: PDSEnv,
	did: string,
): Promise<"already-published" | "submitted" | "not-retained"> {
	if (!did.startsWith("did:plc:")) return "not-retained";
	if ((await plcPublishedState(did)).published) {
		await clearStoredPlcGenesis(env, did).catch(() => {});
		return "already-published";
	}
	const tenant = await resolveTenantAny(env, did);
	const operation = tenant?.config.plcGenesisOperation;
	if (!operation) return "not-retained";
	try {
		await submitPlcOperation(did, operation);
		if (!(await plcPublishedState(did)).published) {
			throw new Error("PLC directory did not confirm the genesis operation");
		}
	} catch (error) {
		// The DID may already exist (submitted externally, or the
		// audit-log fetch above was blocked); re-check, with the
		// Slingshot fallback, before reporting failure.
		if (!(await plcPublishedState(did)).published) throw error;
		await clearStoredPlcGenesis(env, did).catch(() => {});
		return "already-published";
	}
	await clearStoredPlcGenesis(env, did).catch((error) =>
		console.error("Clearing stored PLC genesis failed:", error),
	);
	return "submitted";
}

export function createTenantAdminApp() {
	const app = new Hono<{ Bindings: PDSEnv }>();
	// Structured audit trail for admin mutations. Never log bodies, tokens
	// or one-time secrets; Cloudflare Workers Logs captures the JSON line.
	app.use("/admin/*", async (c, next) => {
		const started = Date.now();
		await next();
		if (c.req.method !== "GET") {
			console.log(
				JSON.stringify({
					type: "audit",
					scope: "admin",
					method: c.req.method,
					path: c.req.path,
					status: c.res.status,
					durationMs: Date.now() - started,
				}),
			);
		}
	});

	app.post("/admin/invites", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req.json<{
			did?: string;
			expiresInDays?: number;
			permanent?: boolean;
		}>();
		if (body.did && (!isDid(body.did) || !body.did.startsWith("did:plc:"))) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected did:plc" },
				400,
			);
		}
		const permanent = body.permanent === true;
		const expiresInDays = body.expiresInDays ?? 7;
		if (
			!permanent &&
			(!Number.isInteger(expiresInDays) ||
				expiresInDays < 1 ||
				expiresInDays > 30)
		) {
			return c.json(
				{ error: "InvalidRequest", message: "expiresInDays must be 1–30" },
				400,
			);
		}
		const invite = generateUserCode();
		// Permanent invites are multi-use and never expire; expires_at is
		// stored far in the future so expiry checks pass untouched.
		const expiresAt = permanent
			? 253402300799000
			: Date.now() + expiresInDays * 86400000;
		await directory(c.env).createInvite(
			await tokenDigest(invite),
			expiresAt,
			body.did,
			permanent,
		);
		return c.json(
			permanent
				? { invite, permanent: true, expiresAt: null }
				: { invite, expiresAt },
		);
	});

	app.get("/admin/accounts", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		return c.json({ accounts: await directory(c.env).listAccounts() });
	});

	/** Export the retained signed genesis operation for external submission. */
	app.get("/admin/accounts/plc-genesis", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const did = c.req.query("did") ?? "";
		if (!isDid(did) || !did.startsWith("did:plc:")) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected did:plc" },
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		if (
			!tenant.config.plcGenesisOperation &&
			!tenant.config.pendingPlcOperation
		) {
			return c.json(
				{
					error: "PlcGenesisNotRetained",
					message:
						"No genesis operation is retained for this account (already submitted, migrated, or created before retention existed)",
					did,
				},
				404,
			);
		}
		return c.json({
			did,
			handle: tenant.handle,
			operation:
				tenant.config.plcGenesisOperation ?? tenant.config.pendingPlcOperation,
		});
	});

	/**
	 * List every retained PLC operation awaiting external submission.
	 *
	 * Worker egress to plc.directory is regularly blocked by its
	 * Cloudflare front (525s), so submitPlcOperation retains the
	 * signed operation as pending and reports success to the
	 * migration client. An external submitter running somewhere the
	 * directory accepts polls this list, POSTs each operation to
	 * https://plc.directory/{did}, and confirms via
	 * POST /admin/accounts/plc-pending/confirm.
	 */
	app.get("/admin/plc-pending", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const pending = [];
		for (const account of await directory(c.env).listAccounts()) {
			const tenant = await resolveTenantAny(c.env, account.did).catch(
				() => null,
			);
			if (!tenant) continue;
			const operation =
				tenant.config.pendingPlcOperation ?? tenant.config.plcGenesisOperation;
			if (!operation) continue;
			pending.push({
				did: tenant.did,
				handle: tenant.handle,
				kind: tenant.config.pendingPlcOperation ? "update" : "genesis",
				operation,
			});
		}
		return c.json({ pending });
	});

	/**
	 * Confirm a retained PLC operation was submitted externally.
	 * Caches it as the latest landed operation (so the next
	 * signPlcOperation has its prev CID) and drops the retained copy.
	 */
	app.post("/admin/accounts/plc-pending/confirm", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req
			.json<{ did?: string }>()
			.catch(() => ({}) as { did?: string });
		if (!body.did || !isDid(body.did) || !body.did.startsWith("did:plc:")) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected did:plc" },
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		const operation =
			tenant.config.pendingPlcOperation ?? tenant.config.plcGenesisOperation;
		if (!operation) {
			return c.json({
				did: body.did,
				handle: tenant.handle,
				result: "nothing-pending",
			});
		}
		await storeLastPlcOperation(c.env, body.did, operation).catch(() => {});
		await clearPendingPlcOperation(c.env, body.did).catch(() => {});
		await clearStoredPlcGenesis(c.env, body.did).catch(() => {});
		return c.json({
			did: body.did,
			handle: tenant.handle,
			result: "confirmed",
			cid: await plcOperationCid(operation),
		});
	});

	/**
	 * Mint a current PLC operation signature token for an account.
	 *
	 * requestPlcOperationSignature only delivers this token by email
	 * when a mail provider is configured; without one, migration
	 * clients (e.g. PDS MOOver) wait for an email that never arrives.
	 * The operator can fetch the same short code here and hand
	 * it to the account owner. Valid for 15 minutes, like the emailed
	 * and CLI-issued tokens.
	 */
	app.get("/admin/accounts/plc-token", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const did = c.req.query("did") ?? "";
		if (!isDid(did)) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected a DID" },
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		const token = generateUserCode();
		const stub = c.env.ACCOUNT.get(c.env.ACCOUNT.idFromName(did));
		await stub
			.account()
			.putEmailToken(
				await hashUserCode(token),
				"plc_operation",
				did,
				"",
				Date.now() + 15 * 60 * 1000,
			);
		return c.json({
			did,
			handle: tenant.handle,
			token,
			expiresAt: Date.now() + 15 * 60 * 1000,
		});
	});

	/**
	 * Import the DID's current PLC operation (fetched by the operator
	 * from somewhere that can reach plc.directory) into the tenant
	 * cache. signPlcOperation needs the prev CID and rotation keys to
	 * build the next operation; when the directory is blocked from
	 * the Worker and nothing is cached yet, this seeds the cache.
	 */
	app.post("/admin/accounts/plc-state", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req
			.json<{ did?: string; operation?: SignedPlcOperation }>()
			.catch(() => ({}) as { did?: string; operation?: SignedPlcOperation });
		if (!body.did || !isDid(body.did) || !body.did.startsWith("did:plc:")) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected did:plc" },
				400,
			);
		}
		if (body.operation?.type !== "plc_operation" || !body.operation.sig) {
			return c.json(
				{
					error: "InvalidRequest",
					message: "Expected the signed plc_operation from the audit log",
				},
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		const cid = await plcOperationCid(body.operation);
		await storeLastPlcOperation(c.env, body.did, body.operation, cid);
		return c.json({ did: body.did, handle: tenant.handle, cid });
	});

	/** Retry submitting the retained genesis operation to plc.directory. */
	app.post("/admin/accounts/retry-plc-genesis", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req
			.json<{ did?: string }>()
			.catch(() => ({}) as { did?: string });
		if (!body.did || !isDid(body.did) || !body.did.startsWith("did:plc:")) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected did:plc" },
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		try {
			if (tenant.config.pendingPlcOperation) {
				await submitPlcOperation(body.did, tenant.config.pendingPlcOperation);
				await storeLastPlcOperation(
					c.env,
					body.did,
					tenant.config.pendingPlcOperation,
				).catch(() => {});
				await clearPendingPlcOperation(c.env, body.did).catch(() => {});
				return c.json({
					did: body.did,
					handle: tenant.handle,
					result: "submitted",
				});
			}
			const result = await ensurePlcGenesisSubmitted(c.env, body.did);
			if (result === "not-retained") {
				return c.json(
					{
						error: "PlcGenesisNotRetained",
						message:
							"No genesis operation is retained for this account and the DID does not resolve on plc.directory",
						did: body.did,
					},
					409,
				);
			}
			return c.json({ did: body.did, handle: tenant.handle, result });
		} catch (error) {
			console.error("PLC genesis retry failed:", error);
			return c.json(
				{
					error: "PlcSubmitFailed",
					message:
						"PLC directory submission failed; the genesis operation remains retained for a later retry or export via GET /admin/accounts/plc-genesis",
					did: body.did,
					operation:
						tenant.config.pendingPlcOperation ??
						tenant.config.plcGenesisOperation,
				},
				502,
			);
		}
	});

	app.get("/admin/accounts/kem", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const did = c.req.query("did") ?? "";
		const tenant = await resolveTenant(c.env, did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		if (!tenant.config.enabled) {
			return c.json({ error: "AccountDisabled" }, 409);
		}
		const kem = await ensureTenantKem(c.env, tenant);
		return c.json({
			did: tenant.did,
			handle: tenant.handle,
			kemPublicKeyMultibase: kem.spacesKemKeyPublic,
			kemDidKey: `did:key:${kem.spacesKemKeyPublic}`,
		});
	});

	/**
	 * Publish the tenant's #atproto_kem key to its PLC document.
	 * Idempotent: if the current operation already carries the same key,
	 * returns alreadyPublished. The PDS signing key is a rotation key
	 * for accounts created here, so it can sign the update itself.
	 * When plc.directory is unreachable from the Worker, the signed
	 * operation is returned for external submission. Callers that can
	 * reach the directory may pass the current operation (cid +
	 * operation from the audit log) to avoid the Worker fetch.
	 */
	app.post("/admin/accounts/publish-kem", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req.json<{
			did: string;
			current?: { cid: string; operation: SignedPlcOperation };
		}>();
		if (!isDid(body.did)) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected a DID" },
				400,
			);
		}
		const tenant = await resolveTenant(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		if (!tenant.config.enabled) {
			return c.json({ error: "AccountDisabled" }, 409);
		}
		const kem = await ensureTenantKem(c.env, tenant);
		const kemDidKey = `did:key:${kem.spacesKemKeyPublic}`;
		if (body.did.startsWith("did:web:")) {
			return c.json({
				did: body.did,
				kemDidKey,
				published: true,
				via: "did.json",
			});
		}
		const current =
			body.current ??
			(await resolveLatestPlcOperation(c.env, body.did).then((log) =>
				log && log.operation.type === "plc_operation"
					? { cid: log.cid, operation: log.operation }
					: null,
			));
		if (!current || current.operation.type !== "plc_operation") {
			return c.json(
				{
					error: "PlcStateUnavailable",
					message:
						"Could not fetch current PLC operation; pass current {cid, operation} from the audit log",
					did: body.did,
					kemDidKey,
				},
				502,
			);
		}
		const op = current.operation;
		if (op.verificationMethods.atproto_kem === kemDidKey) {
			return c.json({
				did: body.did,
				kemDidKey,
				published: true,
				alreadyPublished: true,
			});
		}
		const signingKeypair = await Secp256k1Keypair.import(
			tenant.config.signingKey,
		);
		if (!op.rotationKeys.includes(signingKeypair.did())) {
			return c.json(
				{
					error: "NotRotationKey",
					message:
						"PDS signing key is not a rotation key for this DID; sign with the recovery key instead",
					did: body.did,
					kemDidKey,
				},
				409,
			);
		}
		const signed = await signOperation(
			{
				type: "plc_operation",
				prev: current.cid,
				rotationKeys: op.rotationKeys,
				verificationMethods: {
					...op.verificationMethods,
					atproto_kem: kemDidKey,
				},
				alsoKnownAs: op.alsoKnownAs,
				services: op.services,
			},
			signingKeypair,
		);
		try {
			await submitPlcOperation(body.did, signed);
			return c.json({ did: body.did, kemDidKey, published: true });
		} catch (error) {
			console.error("PLC KEM publish failed:", error);
			return c.json(
				{
					error: "PlcSubmitFailed",
					message: "PLC directory submission failed",
					did: body.did,
					kemDidKey,
					operation: signed,
				},
				502,
			);
		}
	});

	/**
	 * Point the tenant's PLC service endpoint at this PDS hostname.
	 * Idempotent; signed operation returned when plc.directory is
	 * unreachable from the Worker, for external submission.
	 */
	app.post("/admin/accounts/update-plc-endpoint", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req.json<{
			did: string;
			current?: { cid: string; operation: SignedPlcOperation };
		}>();
		if (!isDid(body.did) || !body.did.startsWith("did:plc:")) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected did:plc" },
				400,
			);
		}
		const tenant = await resolveTenant(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		if (!tenant.config.enabled) {
			return c.json({ error: "AccountDisabled" }, 409);
		}
		const endpoint = `https://${c.env.PDS_HOSTNAME}`;
		const current =
			body.current ??
			(await resolveLatestPlcOperation(c.env, body.did).then((log) =>
				log && log.operation.type === "plc_operation"
					? { cid: log.cid, operation: log.operation }
					: null,
			));
		if (!current || current.operation.type !== "plc_operation") {
			return c.json(
				{
					error: "PlcStateUnavailable",
					message:
						"Could not fetch current PLC operation; pass current {cid, operation} from the audit log",
					did: body.did,
					endpoint,
				},
				502,
			);
		}
		const op = current.operation;
		if (op.services.atproto_pds?.endpoint === endpoint) {
			return c.json({
				did: body.did,
				endpoint,
				updated: true,
				alreadyUpdated: true,
			});
		}
		const signingKeypair = await Secp256k1Keypair.import(
			tenant.config.signingKey,
		);
		if (!op.rotationKeys.includes(signingKeypair.did())) {
			return c.json(
				{
					error: "NotRotationKey",
					message:
						"PDS signing key is not a rotation key for this DID; sign with the recovery key instead",
					did: body.did,
					endpoint,
				},
				409,
			);
		}
		const signed = await signOperation(
			{
				type: "plc_operation",
				prev: current.cid,
				rotationKeys: op.rotationKeys,
				verificationMethods: op.verificationMethods,
				alsoKnownAs: op.alsoKnownAs,
				services: {
					...op.services,
					atproto_pds: {
						type: "AtprotoPersonalDataServer",
						endpoint,
					},
				},
			},
			signingKeypair,
		);
		try {
			await submitPlcOperation(body.did, signed);
			return c.json({ did: body.did, endpoint, updated: true });
		} catch (error) {
			console.error("PLC endpoint update failed:", error);
			return c.json(
				{
					error: "PlcSubmitFailed",
					message: "PLC directory submission failed",
					did: body.did,
					endpoint,
					operation: signed,
				},
				502,
			);
		}
	});

	app.post("/admin/accounts/delete", async (c) => {
		if (!isAdmin(c.req.raw, c.env))
			return c.json({ error: "AuthenticationRequired" }, 401);
		const body = await c.req
			.json<{ did: string }>()
			.catch(() => ({}) as { did?: string });
		if (!body.did || !isDid(body.did)) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected a DID" },
				400,
			);
		}
		const { blobsDeleted } = await deleteTenantAccount(c.env, body.did);
		return c.json({ deleted: body.did, blobsDeleted });
	});

	/**
	 * Operator password reset: new password hash, rotated jwtSecret
	 * (every session JWT dies) and authToken, all server-side sessions
	 * and OAuth tokens revoked.
	 */
	app.post("/admin/accounts/reset-password", async (c) => {
		if (!isAdmin(c.req.raw, c.env))
			return c.json({ error: "AuthenticationRequired" }, 401);
		const body = await c.req
			.json<{ did?: string; password?: string }>()
			.catch(() => ({}) as { did?: string; password?: string });
		if (!body.did || !isDid(body.did) || !validPassword(body.password)) {
			return c.json(
				{
					error: "InvalidRequest",
					message:
						passwordValidationError(body.password) ?? "A valid DID is required",
				},
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		const oldAuthToken = tenant.config.authToken;
		const config = {
			...tenant.config,
			passwordHash: await hashPassword(body.password),
			jwtSecret: secureToken(),
			authToken: secureToken(),
		};
		await updateTenantConfig(
			c.env,
			tenant.did,
			tenant.handle,
			config,
			tenant.config.enabled,
		);
		const stub = c.env.ACCOUNT.get(c.env.ACCOUNT.idFromName(tenant.did));
		await stub.configureAccount({
			did: tenant.did,
			signingKey: tenant.config.signingKey,
		});
		await stub.account().revokeAllSessions();
		await stub.authStore().revokeAllTokens(tenant.did);
		await unindexOAuthTokens({ ...c.env, DID: tenant.did }, [oldAuthToken]);
		return c.json({ did: tenant.did, reset: true });
	});

	/**
	 * Operator takedown / freeze / restore. Takedown deactivates the
	 * repo with a distinct status user activation cannot undo, and
	 * emits #account(active=false, status) to the firehose.
	 */
	/**
	 * Operator TOTP reset for a user who lost their authenticator and
	 * backup codes. Clears the secret and backup codes; sessions are
	 * left alone (reset-password covers full credential rotation).
	 */
	app.post("/admin/accounts/reset-totp", async (c) => {
		if (!isAdmin(c.req.raw, c.env))
			return c.json({ error: "AuthenticationRequired" }, 401);
		const body = await c.req
			.json<{ did?: string }>()
			.catch(() => ({}) as { did?: string });
		if (!body.did || !isDid(body.did)) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected a DID" },
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		const stub = c.env.ACCOUNT.get(c.env.ACCOUNT.idFromName(tenant.did));
		await stub.account().clearTotp();
		return c.json({ did: tenant.did, totpReset: true });
	});

	app.post("/admin/accounts/takedown", async (c) => {
		if (!isAdmin(c.req.raw, c.env))
			return c.json({ error: "AuthenticationRequired" }, 401);
		const body = await c.req
			.json<{ did?: string; status?: string | null }>()
			.catch(() => ({}) as { did?: string; status?: string | null });
		if (
			!body.did ||
			!isDid(body.did) ||
			(body.status !== "takendown" &&
				body.status !== "suspended" &&
				body.status !== null &&
				body.status !== undefined)
		) {
			return c.json(
				{
					error: "InvalidRequest",
					message: 'Expected {did, status: "takendown"|"suspended"|null}',
				},
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		const stub = c.env.ACCOUNT.get(c.env.ACCOUNT.idFromName(tenant.did));
		await stub.configureAccount({
			did: tenant.did,
			signingKey: tenant.config.signingKey,
		});
		await stub.repo().setTakedown(body.status ?? null);
		if (body.status) {
			await stub.account().revokeAllSessions();
			await stub.authStore().revokeAllTokens(tenant.did);
		}
		return c.json({
			did: tenant.did,
			status: body.status ?? null,
			active: !body.status,
		});
	});

	app.post("/admin/accounts/activate", async (c) => {
		if (!isAdmin(c.req.raw, c.env))
			return c.json({ error: "AuthenticationRequired" }, 401);
		const body = await c.req
			.json<{ did?: string }>()
			.catch(() => ({}) as { did?: string });
		if (!body.did || !isDid(body.did)) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected {did}" },
				400,
			);
		}
		const tenant = await resolveTenantAny(c.env, body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);
		// Clear the migration flag first so later requests stop
		// forcing the repo deactivated, then activate the repo
		// itself (emits #account/#identity/#sync).
		if (tenant.config.migrationPending) {
			const { migrationPending: _done, ...config } = tenant.config;
			await updateTenantConfig(
				c.env,
				tenant.did,
				tenant.handle,
				config as Record<string, unknown>,
				true,
			);
		} else {
			await directory(c.env).setAccountEnabled(tenant.did, true);
		}
		const stub = c.env.ACCOUNT.get(c.env.ACCOUNT.idFromName(tenant.did));
		await stub.configureAccount({
			did: tenant.did,
			signingKey: tenant.config.signingKey,
			initialActive: true,
		});
		try {
			await stub.repo().activateAccount();
		} catch (error) {
			const message = error instanceof Error ? error.message : "";
			if (message.includes("AccountTakenDown")) {
				return c.json(
					{
						error: "AccountTakenDown",
						message: "Account has been taken down by the operator",
					},
					403,
				);
			}
			throw error;
		}
		return c.json({ did: tenant.did, handle: tenant.handle, active: true });
	});

	app.post("/admin/firehose/reset", async (c) => {
		if (!isAdmin(c.req.raw, c.env))
			return c.json({ error: "AuthenticationRequired" }, 401);
		const tenants = directory(c.env);
		let closed = await tenants.closeFirehoseSockets();
		for (const account of await tenants.listAccounts()) {
			const stub = c.env.ACCOUNT.get(c.env.ACCOUNT.idFromName(account.did));
			closed += await stub.closeFirehoseSockets();
		}
		return c.json({ closed });
	});

	app.post("/admin/accounts/create", async (c) => {
		const body = await c.req.json<{
			invite: string;
			handle: string;
			password: string;
		}>();
		if (
			typeof body.invite !== "string" ||
			!body.invite ||
			!isHandle(body.handle) ||
			!validPassword(body.password)
		) {
			return c.json(
				{
					error: "InvalidRequest",
					message:
						passwordValidationError(body.password) ??
						"A valid invite and handle are required",
				},
				400,
			);
		}
		const result = await createTenantAccount(c.env, {
			invite: body.invite,
			handle: body.handle,
			password: body.password,
			activate: false,
		});
		if (!result.ok) {
			return c.json(
				{
					error: result.error,
					message: result.message,
					...(result.did ? { did: result.did } : {}),
					...(result.handle ? { handle: result.handle } : {}),
					...(result.recoveryKey ? { recoveryKey: result.recoveryKey } : {}),
					...(result.operation ? { operation: result.operation } : {}),
				},
				result.status,
			);
		}
		return c.json({
			did: result.did,
			handle: result.handle,
			recoveryKey: result.recoveryKey,
			message:
				"Save the recovery key securely. It is not stored by this PDS and cannot be retrieved later. Add the DNS TXT record _atproto.<handle> = did=<DID>, then ask the administrator to verify and activate the account.",
		});
	});

	app.post("/admin/accounts/create-did-web", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req.json<{
			invite: string;
			handle: string;
			password: string;
		}>();
		if (
			typeof body.invite !== "string" ||
			!body.invite ||
			!isHandle(body.handle) ||
			!validPassword(body.password)
		) {
			return c.json(
				{
					error: "InvalidRequest",
					message:
						passwordValidationError(body.password) ??
						"A valid invite and handle are required",
				},
				400,
			);
		}
		const result = await createDidWebTenant(c.env, body);
		if (!result.ok) {
			return c.json(
				{ error: result.error, message: result.message },
				result.status,
			);
		}
		return c.json({
			did: result.did,
			handle: result.handle,
			message:
				"Route https://<handle> to this Worker so /.well-known/did.json resolves, then the account is usable.",
		});
	});

	app.post("/admin/accounts/migrate", async (c) => {
		const body = await c.req.json<{
			invite: string;
			did: string;
			handle: string;
			password: string;
		}>();
		if (
			typeof body.invite !== "string" ||
			!body.invite ||
			!isDid(body.did) ||
			!body.did.startsWith("did:plc:") ||
			!isHandle(body.handle) ||
			!validPassword(body.password)
		) {
			return c.json(
				{
					error: "InvalidRequest",
					message:
						passwordValidationError(body.password) ??
						"A valid invite, existing did:plc and handle are required",
				},
				400,
			);
		}
		if (!c.env.ACCOUNT_ENCRYPTION_KEY) {
			return c.json({ error: "ServerConfigurationError" }, 503);
		}
		const tenants = directory(c.env);
		const inviteHash = await tokenDigest(body.invite);
		const invite = await tenants.getInvite(inviteHash);
		if (
			!invite ||
			invite.used ||
			invite.expiresAt <= Date.now() ||
			(invite.did && invite.did !== body.did)
		) {
			return c.json({ error: "InvalidInvite" }, 403);
		}
		if (await tenants.getAccountAny(body.did)) {
			return c.json({ error: "AccountAlreadyHosted" }, 409);
		}
		const claimError = validateClaimableHandle(
			c.env,
			body.handle.toLowerCase(),
		);
		if (claimError) {
			return c.json({ error: "InvalidHandle", message: claimError }, 400);
		}
		const latest = await getLatestPlcOperation(body.did);
		if (!latest || latest.operation.type !== "plc_operation") {
			return c.json(
				{
					error: "InvalidDID",
					message: "The DID must have a resolvable did:plc operation.",
				},
				400,
			);
		}
		const handleResponse = await verifyHandleDns(body.handle, body.did);
		if (handleResponse !== "verified") {
			return c.json(
				{
					error: "HandleVerificationFailed",
					message:
						typeof handleResponse === "string"
							? handleResponse
							: `Publish TXT _atproto.${body.handle} = did=${body.did} before preparing migration.`,
				},
				409,
			);
		}

		const signingKeypair = await Secp256k1Keypair.create({
			exportable: true,
		});
		const signingKey = Buffer.from(await signingKeypair.export()).toString(
			"hex",
		);
		const authToken = secureToken();
		const account = {
			did: body.did,
			handle: body.handle.toLowerCase(),
			signingKey,
			signingKeyPublic: signingKeypair.did().replace("did:key:", ""),
			jwtSecret: secureToken(),
			authToken,
			passwordHash: await hashPassword(body.password),
			enabled: true,
			migrationPending: true,
			...(await generateSpacesKem()),
		};
		const created = await tenants.consumeInviteAndPutAccount(
			inviteHash,
			account.did,
			account.handle,
			await sealTenantData(
				c.env.ACCOUNT_ENCRYPTION_KEY,
				JSON.stringify(account),
				account.did,
			),
			null,
			true,
		);
		if (created !== "created") {
			return c.json(
				{
					error:
						created === "handle-taken" ? "HandleNotAvailable" : "InvalidInvite",
				},
				created === "handle-taken" ? 409 : 403,
			);
		}
		return c.json({
			did: account.did,
			handle: account.handle,
			authToken,
			pdsHostname: c.env.PDS_HOSTNAME,
			message:
				"Save the one-time authToken securely. Use it as AUTH_TOKEN in the target PDS CLI config, run `pds identity` to move the DID, then `pds migrate` and `pds activate`.",
		});
	});

	app.post("/admin/accounts/verify-handle", async (c) => {
		if (!isAdmin(c.req.raw, c.env)) {
			return c.json({ error: "AuthenticationRequired" }, 401);
		}
		const body = await c.req.json<{ did: string }>();
		if (!isDid(body.did)) {
			return c.json(
				{ error: "InvalidRequest", message: "Expected a DID" },
				400,
			);
		}
		const tenant = await directory(c.env).getAccountAny(body.did);
		if (!tenant) return c.json({ error: "AccountNotFound" }, 404);

		// If creation-time PLC submission failed, the signed genesis
		// operation was retained; retry it before checking anything
		// else so activation does not strand on a missing DID.
		try {
			await ensurePlcGenesisSubmitted(c.env, tenant.did);
		} catch (error) {
			console.error("PLC genesis retry during verify-handle failed:", error);
			return c.json(
				{
					error: "PlcSubmitFailed",
					message:
						"PLC directory submission failed; the genesis operation remains retained. Retry verify-handle later or export it via GET /admin/accounts/plc-genesis for external submission.",
					did: tenant.did,
				},
				502,
			);
		}

		const verification = await verifyHandleDns(tenant.handle, tenant.did);
		if (verification !== "verified") {
			return c.json(
				{
					error: "HandleVerificationFailed",
					message:
						typeof verification === "string"
							? verification
							: `Expected TXT record _atproto.${tenant.handle} with value "did=${tenant.did}"`,
				},
				409,
			);
		}

		// The PLC document must actually point at this PDS; a handle
		// TXT alone does not make this server the account's home.
		if (tenant.did.startsWith("did:plc:")) {
			const { endpoint } = await plcPublishedState(tenant.did);
			if (endpoint !== `https://${c.env.PDS_HOSTNAME}`) {
				return c.json(
					{
						error: "PlcEndpointMismatch",
						message: `PLC document does not point at https://${c.env.PDS_HOSTNAME}`,
					},
					409,
				);
			}
		}
		await directory(c.env).setAccountEnabled(tenant.did, true);
		const resolved = await resolveTenantAny(c.env, tenant.did);
		if (resolved?.config.migrationPending) {
			const { migrationPending: _done, ...config } = resolved.config;
			await updateTenantConfig(
				c.env,
				resolved.did,
				resolved.handle,
				config,
				true,
			);
		}
		return c.json({ did: tenant.did, handle: tenant.handle, active: true });
	});

	return app;
}

export async function verifyHandleDns(
	handle: string,
	did: string,
): Promise<"verified" | string | null> {
	const query = new URL("https://cloudflare-dns.com/dns-query");
	query.searchParams.set("name", `_atproto.${handle}`);
	query.searchParams.set("type", "TXT");
	const response = await fetch(query, {
		headers: { Accept: "application/dns-json" },
	});
	if (!response.ok) {
		throw new Error(`DNS verification request failed (${response.status})`);
	}
	const result = (await response.json()) as {
		Answer?: Array<{ data?: string }>;
	};
	const answer = (result.Answer ?? []).some(
		(item) => item.data?.replaceAll('"', "") === `did=${did}`,
	);
	return answer ? "verified" : null;
}

async function ensureTenantKem(
	env: PDSEnv,
	tenant: { did: string; handle: string; config: TenantConfig },
): Promise<{ spacesKemKey: string; spacesKemKeyPublic: string }> {
	if (tenant.config.spacesKemKey && tenant.config.spacesKemKeyPublic) {
		return {
			spacesKemKey: tenant.config.spacesKemKey,
			spacesKemKeyPublic: tenant.config.spacesKemKeyPublic,
		};
	}
	const kem = await generateSpacesKem();
	await updateTenantConfig(
		env,
		tenant.did,
		tenant.handle,
		{ ...tenant.config, ...kem } as Record<string, unknown>,
		tenant.config.enabled,
	);
	return kem;
}

export interface TenantConfig {
	did: string;
	handle: string;
	signingKey: string;
	signingKeyPublic: string;
	jwtSecret: string;
	passwordHash: string;
	authToken: string;
	enabled: boolean;
	migrationPending?: boolean;
	/** Signed genesis op retained (sealed) until PLC submission succeeds. */
	plcGenesisOperation?: SignedPlcOperation;
	/** Signed PLC update retained (sealed) until submission succeeds. */
	pendingPlcOperation?: SignedPlcOperation;
	/**
	 * Latest PLC operation this PDS has seen land, cached (sealed) so
	 * signPlcOperation can build the next operation (prev CID +
	 * rotation keys) when plc.directory is unreachable from the
	 * Worker. A Slingshot mini-doc cannot substitute: it has neither.
	 */
	lastPlcOperation?: { cid: string; operation: SignedPlcOperation };
	spacesKemKey?: string;
	spacesKemKeyPublic?: string;
	email?: string;
}

async function openTenantConfig(
	env: PDSEnv,
	tenant: { did: string; handle: string; sealedConfig: string },
): Promise<{ did: string; handle: string; config: TenantConfig }> {
	const config = JSON.parse(
		await openTenantData(
			env.ACCOUNT_ENCRYPTION_KEY ?? "",
			tenant.sealedConfig,
			isLegacySealedData(tenant.sealedConfig) ? undefined : tenant.did,
		),
	) as TenantConfig;
	if (isLegacySealedData(tenant.sealedConfig)) {
		// Migrate to AAD-bound v2 on first read.
		await directory(env).putAccountConfig(
			tenant.did,
			await sealTenantData(
				env.ACCOUNT_ENCRYPTION_KEY ?? "",
				JSON.stringify(config),
				tenant.did,
			),
		);
	}
	return { did: tenant.did, handle: tenant.handle, config };
}

export async function resolveTenant(
	env: PDSEnv,
	identifier: string,
): Promise<{ did: string; handle: string; config: TenantConfig } | null> {
	const tenant = await directory(env).getAccount(identifier);
	if (!tenant) return null;
	return openTenantConfig(env, tenant);
}

/** Like resolveTenant but includes disabled accounts (admin paths). */
export async function resolveTenantAny(
	env: PDSEnv,
	identifier: string,
): Promise<{ did: string; handle: string; config: TenantConfig } | null> {
	const tenant = await directory(env).getAccountAny(identifier);
	if (!tenant) return null;
	return openTenantConfig(env, tenant);
}

/** Persist an updated tenant config (e.g. lazily generated KEM key). */
export async function updateTenantConfig(
	env: PDSEnv,
	did: string,
	handle: string,
	config: Record<string, unknown>,
	enabled: boolean,
): Promise<void> {
	void handle;
	void enabled;
	await directory(env).putAccountConfig(
		did,
		await sealTenantData(
			env.ACCOUNT_ENCRYPTION_KEY ?? "",
			JSON.stringify(config),
			did,
		),
	);
}

/** Move a tenant to a new handle in the directory; false if taken. */
export async function syncTenantHandle(
	env: PDSEnv,
	did: string,
	handle: string,
): Promise<boolean> {
	const ok = await directory(env).updateAccountHandle(did, handle);
	if (!ok) return false;
	const tenant = await resolveTenantAny(env, did);
	if (tenant && tenant.config.handle !== handle) {
		await updateTenantConfig(
			env,
			did,
			handle,
			{ ...tenant.config, handle },
			tenant.config.enabled,
		);
	}
	return true;
}

/**
 * Delete a tenant completely: terminal #account(deleted) firehose
 * event first (while the directory record still exists so ingest
 * accepts it), then the directory record (tombstone makes later
 * ingest reject racing writes), then space DOs, blobs and the
 * account DO. Idempotent: re-running completes remaining steps.
 */
export async function deleteTenantAccount(
	env: PDSEnv,
	did: string,
): Promise<{ blobsDeleted: number }> {
	const tenant = await resolveTenantAny(env, did).catch(() => null);
	const stub = env.ACCOUNT.get(env.ACCOUNT.idFromName(did));
	if (tenant) {
		try {
			await stub.configureAccount({
				did,
				signingKey: tenant.config.signingKey,
			});
			await stub.repo().emitAccountDeleted();
			await stub.forwardFirehoseEvents();
		} catch (error) {
			console.error("Account-deleted event failed:", error);
		}
	}
	await directory(env).deleteAccount(did);
	if (env.SPACES && env.SPACES_INDEX) {
		const index = env.SPACES_INDEX.get(
			env.SPACES_INDEX.idFromName(`spaces:${did}`),
		);
		let afterUri: string | undefined;
		for (;;) {
			const page = await index.rpcList({ limit: 500, afterUri });
			for (const entry of page.spaces) {
				await env.SPACES.get(
					env.SPACES.idFromName(`${did}|${entry.uri}`),
				).rpcDestroy();
			}
			if (!page.hasMore || page.spaces.length === 0) break;
			afterUri = page.spaces[page.spaces.length - 1]!.uri;
		}
		await index.rpcDestroy();
	}
	let blobsDeleted = 0;
	if (env.BLOBS) {
		let cursor: string | undefined;
		for (;;) {
			const listed = await env.BLOBS.list({
				prefix: `${did}/`,
				cursor,
				limit: 500,
			});
			if (listed.objects.length > 0) {
				await env.BLOBS.delete(listed.objects.map((o) => o.key));
				blobsDeleted += listed.objects.length;
			}
			if (!listed.truncated) break;
			cursor = listed.cursor;
		}
	}
	await stub.wipeAllData();
	return { blobsDeleted };
}
