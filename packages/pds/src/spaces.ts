/**
 * Atproto spaces (alpha) — PDS integration.
 *
 * The engine lives in @getcirrus/spaces; this module supplies the
 * account-specific pieces: the concrete Durable Object classes, the host
 * adapter (operator identity, DID resolution, session auth, record
 * validation), and the user's-PDS role endpoint getDelegationToken.
 * Everything mounts whenever Spaces are enabled (on by default; set
 * SPACES_ENABLED="false" to disable).
 */

import { Hono } from "hono";
import type { Context } from "hono";
import { Secp256k1Keypair, verifySignature } from "@atproto/crypto";
import {
	SpaceDurableObject as EngineSpaceDurableObject,
	SpaceIndexDurableObject as EngineSpaceIndexDurableObject,
	SPACE_SCHEMA_VERSION,
	createDelegationToken,
	createSpaceRoutes,
	promotePendingSpaceBlob,
	requireSpaceUri,
	parseSpaceErrorCode,
	spaceBlobRootPrefix,
	spaceErrorStatus,
	spaceScopeNeededFor,
} from "@getcirrus/spaces";
import type {
	SpaceHostConfig,
	SpaceRoutesHost,
	SpaceScopeMatch,
	SpaceSessionAuth,
	SpaceStub,
	SpaceIndexStub,
} from "@getcirrus/spaces";
import { allowsSpace, permissionsFor } from "@getcirrus/oauth-provider";
import { getProvider } from "./oauth.js";
import { verifyAccessToken, TokenExpiredError } from "./session.js";
import { isSessionLive } from "./middleware/auth.js";
import { InvalidRecordError, validator } from "./validation.js";
import { DidResolver } from "./did-resolver.js";
import type { PDSEnv } from "./types.js";
import { resolveTenant } from "./tenant-admin.js";
import { isSpacesEnabled } from "./features.js";

/**
 * The account's space DO: host identity comes from the PDS environment.
 * This is the only place `env.DID` crosses into the engine.
 */
export class SpaceDurableObject extends EngineSpaceDurableObject<PDSEnv> {
	private keypairPromise: Promise<Secp256k1Keypair> | null = null;

	/**
	 * Tenant that owns this DO. Multi-tenant space DOs are named
	 * `${operatorDid}|${spaceUri}` so the owner is known even before the
	 * meta row exists (needed for encryption during rpcInit).
	 */
	private hostDidFromName(): string | null {
		const name = this.ctx.id.name;
		if (!name) return null;
		const separator = name.indexOf("|");
		if (separator <= 0) return null;
		const did = name.slice(0, separator);
		return did.startsWith("did:") ? did : null;
	}

	protected async getHostConfig(): Promise<SpaceHostConfig> {
		if (this.env.MULTI_TENANT === "true") {
			// Prefer the tenant prefix of the DO name: a writer-role DO for a
			// foreign space is owned by the local tenant, not the authority.
			const row = this.ctx.storage.sql
				.exec("SELECT authority FROM meta LIMIT 1")
				.toArray()[0];
			const authority = row?.authority as string | undefined;
			const hostDid = this.hostDidFromName() ?? authority;
			if (!hostDid) {
				throw new Error("Space authority is not initialized");
			}
			const tenant = await resolveTenant(this.env, hostDid);
			if (!tenant) {
				throw new Error(`Space host tenant not found: ${hostDid}`);
			}
			return {
				operatorDid: hostDid,
				getKeypair: () => Secp256k1Keypair.import(tenant.config.signingKey),
				getKeypairFor: async (did: string) => {
					const issuer = await resolveTenant(this.env, did);
					if (!issuer) throw new Error(`Tenant not found: ${did}`);
					return Secp256k1Keypair.import(issuer.config.signingKey);
				},
				getKemPrivateKey: () => tenant.config.spacesKemKey ?? null,
				outboundFetch: internalSpaceFetch(this.env),
			};
		}
		return {
			operatorDid: this.env.DID,
			getKeypair: () => {
				this.keypairPromise ??= Secp256k1Keypair.import(this.env.SIGNING_KEY);
				return this.keypairPromise;
			},
			getKemPrivateKey: () => this.env.SPACES_KEM_KEY ?? null,
		};
	}
}

export class SpaceIndexDurableObject extends EngineSpaceIndexDurableObject<PDSEnv> {}

export interface SpacesAppDeps {
	env: PDSEnv;
	didResolver: DidResolver;
	getKeypair: () => Promise<Secp256k1Keypair>;
	/** Whether the account is active (a deactivated authority issues nothing). */
	isAccountActive: () => Promise<boolean>;
}

/** Data-location-aware stub creation, matching getAccountDO's handling. */
function getSpaceDO(env: PDSEnv, uri: string): SpaceStub {
	// Per-operator naming in multi-tenant mode: two tenants in the same
	// space (authority/writer or co-writers) must not share one DO.
	const name =
		env.MULTI_TENANT === "true" && env.DID ? `${env.DID}|${uri}` : uri;
	return locatedStub(env, env.SPACES!, name);
}

function getSpaceIndexDO(env: PDSEnv): SpaceIndexStub {
	const name =
		env.MULTI_TENANT === "true" && env.DID ? `spaces:${env.DID}` : "spaces";
	return locatedStub(env, env.SPACES_INDEX!, name);
}

function locatedStub<T extends Rpc.DurableObjectBranded | undefined>(
	env: PDSEnv,
	namespace: DurableObjectNamespace<T>,
	name: string,
): DurableObjectStub<T> {
	const location = env.DATA_LOCATION;
	// "eu" is a jurisdiction (hard guarantee) — space data must not end up
	// in a different jurisdiction from the account. Everything else is a
	// best-effort hint.
	if (location === "eu") {
		const jurisdiction = namespace.jurisdiction("eu");
		return jurisdiction.get(jurisdiction.idFromName(name));
	}
	const id = namespace.idFromName(name);
	if (location && location !== "auto") {
		return namespace.get(id, { locationHint: location });
	}
	return namespace.get(id);
}

/**
 * After an upload: promote the blob into any space whose imported repo
 * references it (`com.atproto.space.importRepo` brings records whose blobs
 * are uploaded afterwards). A no-op unless the spaces bindings exist. The
 * space data already lives in the bindings, so this runs with the flag off
 * too, as reset and status do.
 */
export async function promoteUploadedSpaceBlob(
	env: PDSEnv,
	cid: string,
): Promise<void> {
	// Without Spaces enabled and an encryption key, do not pay an index DO
	// round trip or promote plaintext blobs into a space prefix; pending
	// claims remain queued until Spaces are enabled with a key.
	if (
		!isSpacesEnabled(env) ||
		!env.SPACES_INDEX ||
		!env.BLOBS ||
		!env.SPACES_KEM_KEY
	) {
		return;
	}
	await promotePendingSpaceBlob({
		bucket: env.BLOBS,
		did: env.DID,
		cid,
		claimPendingBlob: (blobCid) =>
			getSpaceIndexDO(env).rpcClaimPendingBlob(blobCid),
		encryption: { kemPrivateKey: env.SPACES_KEM_KEY },
	});
}

/**
 * Fallback app mounted when SPACES_ENABLED is set but the SPACES /
 * SPACES_INDEX Durable Object bindings are absent: every space and
 * memberspace method answers 503 with a pointer at the fix, and
 * everything else falls through.
 *
 * Nothing in this module may throw for a missing binding at module scope:
 * Cloudflare's deploy-time startup validation evaluates the Worker with
 * vars visible but Durable Object bindings not yet materialized, so a
 * startup throw fails every deploy with the flag set — and a genuine
 * misconfiguration should degrade the spaces surface, never take the
 * public repo path down with it.
 */
export function createSpacesUnavailableApp(): Hono {
	const app = new Hono();
	app.all("/xrpc/:method", async (c, next) => {
		const method = c.req.param("method");
		if (
			!method.startsWith("com.atproto.space.") &&
			!method.startsWith("com.atproto.memberspace.")
		) {
			return next();
		}
		return c.json(
			{
				error: "ServiceUnavailable",
				message:
					"Spaces are enabled but the SPACES / SPACES_INDEX Durable Object bindings are missing. Add them to wrangler.jsonc (migration v2) or set SPACES_ENABLED=false.",
			},
			503,
		);
	});
	return app;
}

/**
 * Fetch that dispatches same-host space notifications internally.
 * A Worker cannot fetch its own hostname, so when the target tenant
 * lives on this PDS, the request is handed directly to that tenant's
 * spaces app instead of going over HTTP.
 */
export function internalSpaceFetch(env: PDSEnv): typeof fetch {
	return async (input, init) => {
		const url = new URL(
			typeof input === "string" ? input : (input as Request).url,
		);
		const method = url.pathname.split("/").pop() ?? "";
		if (
			env.MULTI_TENANT === "true" &&
			url.hostname === env.PDS_HOSTNAME &&
			(method === "notifyRepoUpdate" || method === "notifyCredentialsRevoked")
		) {
			// Rebuild the request with a materialized body: init may
			// carry an AbortSignal / stream that does not survive
			// re-wrapping for internal dispatch.
			const raw = new Request(url, init);
			const bodyText = await raw
				.clone()
				.text()
				.catch(() => "");
			const request = new Request(url, {
				method: raw.method,
				headers: raw.headers,
				body: bodyText || undefined,
			});
			let targetDid: string | null = null;
			if (method === "notifyRepoUpdate") {
				const body = (await request
					.clone()
					.json()
					.catch(() => ({}))) as { space?: string };
				targetDid = body.space?.startsWith("at:space/")
					? (body.space.split("/")[1] ?? null)
					: null;
			} else {
				const auth = request.headers.get("Authorization") ?? "";
				const payload = auth.replace(/^Bearer /, "").split(".")[1];
				if (payload) {
					try {
						const decoded = JSON.parse(
							atob(payload.replace(/-/g, "+").replace(/_/g, "/")),
						) as { aud?: string };
						targetDid = decoded.aud?.split("#")[0] ?? null;
					} catch {
						targetDid = null;
					}
				}
			}
			if (targetDid) {
				const tenant = await resolveTenant(env, targetDid);
				if (tenant) {
					const tenantEnv: PDSEnv = {
						...env,
						DID: tenant.did,
						HANDLE: tenant.handle,
						AUTH_TOKEN: tenant.config.authToken,
						SIGNING_KEY: tenant.config.signingKey,
						SIGNING_KEY_PUBLIC: tenant.config.signingKeyPublic,
						JWT_SECRET: tenant.config.jwtSecret,
						PASSWORD_HASH: tenant.config.passwordHash,
						SPACES_KEM_KEY: tenant.config.spacesKemKey,
						SPACES_KEM_KEY_PUBLIC: tenant.config.spacesKemKeyPublic,
					};
					const app = createSpacesApp({
						env: tenantEnv,
						didResolver: new DidResolver({ timeout: 3000 }),
						getKeypair: () => Secp256k1Keypair.import(tenant.config.signingKey),
						isAccountActive: async () => true,
					});
					return app.fetch(request, tenantEnv);
				}
			}
		}
		return globalThis.fetch(input, init);
	};
}

/**
 * Build the host adapter and the complete spaces Hono app: the engine's
 * space and memberspace routes plus the PDS-level getDelegationToken.
 */
export function createSpacesApp(deps: SpacesAppDeps): Hono {
	const { env, didResolver, getKeypair } = deps;

	/**
	 * Resolve a DID's `#atproto` key to a did:key string. Space tokens are
	 * signed with it, like any other account's.
	 */
	async function getSigningKey(
		iss: string,
		forceRefresh: boolean,
	): Promise<string> {
		// The operator's own key never goes through resolution: a Worker
		// cannot fetch its own hostname (same-zone subrequests are blocked),
		// and the delegation-for-own-space flow verifies tokens this Worker
		// minted seconds earlier. The public key is already in the env.
		if (iss === env.DID) {
			return `did:key:${env.SIGNING_KEY_PUBLIC}`;
		}
		if (env.MULTI_TENANT === "true") {
			const tenant = await resolveTenant(env, iss).catch(() => null);
			if (tenant) return `did:key:${tenant.config.signingKeyPublic}`;
		}
		const doc = await didResolver.resolve(iss, { forceRefresh });
		if (!doc) throw new Error(`Could not resolve DID: ${iss}`);
		const methods = (doc.verificationMethod ?? []) as Array<{
			id: string;
			publicKeyMultibase?: string;
		}>;
		const method = methods.find(
			(m) => m.id === "#atproto" || m.id.endsWith("#atproto"),
		);
		if (!method?.publicKeyMultibase) {
			throw new Error(`No #atproto key in DID document for ${iss}`);
		}
		return `did:key:${method.publicKeyMultibase}`;
	}

	/** Resolve a `did[#fragment]` service identifier to its endpoint. */
	async function resolveServiceEndpoint(
		service: string,
	): Promise<string | null> {
		const [did, fragment] = service.split("#") as [string, string?];
		// A Worker cannot fetch its own hostname, so the operator's own
		// service (a syncer registering this PDS, a space it writes into
		// as its own authority) is answered from the env.
		if (did === env.DID && (!fragment || fragment === "atproto_pds")) {
			return `https://${env.PDS_HOSTNAME}`;
		}
		if (
			env.MULTI_TENANT === "true" &&
			(!fragment || fragment === "atproto_pds")
		) {
			const tenant = await resolveTenant(env, did).catch(() => null);
			if (tenant) return `https://${env.PDS_HOSTNAME}`;
		}
		const doc = await didResolver.resolve(did);
		if (!doc) return null;
		const services = (doc.service ?? []) as Array<{
			id: string;
			serviceEndpoint: unknown;
		}>;
		const entry = fragment
			? services.find(
					(s) => s.id === `#${fragment}` || s.id.endsWith(`#${fragment}`),
				)
			: services.find(
					(s) => s.id === "#atproto_pds" || s.id.endsWith("#atproto_pds"),
				);
		return typeof entry?.serviceEndpoint === "string"
			? entry.serviceEndpoint
			: null;
	}

	/**
	 * Verify an inbound service-auth JWT from a foreign issuer (notifyRepoUpdate
	 * and notifyCredentialsRevoked): ES256K signature against the issuer's
	 * #atproto key, expiry, and the lxm method binding. Resolution failures
	 * surface as auth errors, never 500s.
	 */
	async function verifyForeignServiceJwt(
		token: string,
		lxm: string,
	): Promise<{ iss: string; aud: string }> {
		const parts = token.split(".");
		if (parts.length !== 3) throw new Error("Malformed service JWT");
		const decode = (part: string) =>
			JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as Record<
				string,
				unknown
			>;
		const payload = decode(parts[1]!);
		const iss = payload.iss;
		const aud = payload.aud;
		if (typeof iss !== "string" || typeof aud !== "string") {
			throw new Error("Service JWT missing iss or aud");
		}
		if (payload.lxm !== lxm) {
			throw new Error(`Service JWT not bound to ${lxm}`);
		}
		if (
			typeof payload.exp !== "number" ||
			payload.exp < Math.floor(Date.now() / 1000) - 5
		) {
			throw new Error("Service JWT expired");
		}
		const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
		const sigB64 = parts[2]!.replace(/-/g, "+").replace(/_/g, "/");
		const sig = Uint8Array.from(atob(sigB64), (ch) => ch.charCodeAt(0));
		const verifyWith = async (forceRefresh: boolean) =>
			verifySignature(
				await getSigningKey(iss, forceRefresh),
				signingInput,
				sig,
			);
		// Forced refresh on failure survives key rotation.
		if (!(await verifyWith(false)) && !(await verifyWith(true))) {
			throw new Error("Invalid service JWT signature");
		}
		return { iss, aud };
	}

	/**
	 * Session authentication for space routes. Accepts OAuth tokens
	 * carrying space: grants and the operator's own full-access sessions
	 * (AUTH_TOKEN, password and passkey sessions). App passwords are
	 * excluded in the alpha; service JWTs never reach spaces.
	 */
	async function authenticate(
		c: Context,
	): Promise<SpaceSessionAuth | Response> {
		const auth = c.req.header("Authorization");
		if (!auth) {
			return c.json(
				{ error: "AuthMissing", message: "Authentication Required" },
				401,
			);
		}
		const authParts = auth.split(" ");
		if (authParts.length !== 2 || !authParts[0] || !authParts[1]) {
			return c.json(
				{ error: "InvalidToken", message: "Malformed authorization header" },
				400,
			);
		}
		const scheme = authParts[0].toLowerCase();

		if (scheme === "dpop") {
			const provider = getProvider(env);
			const tokenData = await provider.verifyAccessToken(c.req.raw);
			if (!tokenData) {
				return c.json(
					{
						error: "invalid_token",
						message:
							authParts[1].split(".").length !== 3
								? "Malformed token"
								: "Invalid access token",
					},
					401,
				);
			}
			if (tokenData.sub !== env.DID) {
				return c.json(
					{
						error: "AuthenticationRequired",
						message: "OAuth token subject does not match this account",
					},
					401,
				);
			}
			const perms = permissionsFor(tokenData.scope);
			return {
				did: tokenData.sub,
				fullTrust: false,
				allowsSpace: (match: SpaceScopeMatch) =>
					allowsSpace(perms, match as never),
			};
		}

		if (scheme === "atproto-space-credential") {
			return c.json(
				{ error: "InvalidToken", message: "Unexpected authorization type" },
				400,
			);
		}
		if (scheme !== "bearer") {
			return c.json(
				{
					error: "InvalidToken",
					message: `Unsupported authorization type: ${authParts[0]}`,
				},
				400,
			);
		}
		const token = authParts[1];

		if (token === env.AUTH_TOKEN) {
			return { did: env.DID, fullTrust: true, allowsSpace: () => true };
		}

		try {
			const payload = await verifyAccessToken(
				token,
				env.JWT_SECRET,
				`did:web:${env.PDS_HOSTNAME}`,
			);
			if (payload.sub !== env.DID) {
				return c.json(
					{
						error: "AuthenticationRequired",
						message: "Invalid access token",
					},
					401,
				);
			}
			if (payload.apf === true) {
				// App passwords are a deprecated credential class; there is no
				// reason to widen their reach into a new data model.
				// InvalidToken, as the reference answers ("Bad token scope").
				return c.json(
					{
						error: "InvalidToken",
						message:
							"Bad token scope: app passwords cannot access atproto spaces",
					},
					400,
				);
			}
			if (!(await isSessionLive(env, payload))) {
				return c.json(
					{
						error: "AuthenticationRequired",
						message: "Session has been revoked",
					},
					401,
				);
			}
			return { did: env.DID, fullTrust: true, allowsSpace: () => true };
		} catch (err) {
			if (err instanceof TokenExpiredError) {
				return c.json({ error: "ExpiredToken", message: err.message }, 400);
			}
		}

		return c.json(
			{ error: "InvalidToken", message: "Token could not be verified" },
			400,
		);
	}

	const host: SpaceRoutesHost = {
		operatorDid: env.DID,
		blobs: env.BLOBS,
		getKeypair,
		getKemPrivateKey: () => env.SPACES_KEM_KEY ?? null,
		getSigningKey,
		resolveServiceEndpoint,
		verifyServiceJwt: verifyForeignServiceJwt,
		authenticate,
		isAccountActive: deps.isAccountActive,
		validateRecord: ({ collection, record, rkey, validate }) => {
			const result = validator.validate({ collection, record, rkey, validate });
			return { record: result.record, status: result.status };
		},
		outboundFetch: internalSpaceFetch(env),
		getSpaceDO: (uri) => getSpaceDO(env, uri),
		getIndexDO: () => getSpaceIndexDO(env),
	};

	const app = createSpaceRoutes(host);

	// ------------------------------------------------------------------
	// User's-PDS role: delegation minting
	// ------------------------------------------------------------------

	app.get("/xrpc/com.atproto.space.getDelegationToken", async (c) => {
		try {
			const ref = requireSpaceUri(c.req.query("space"));
			const session = await authenticate(c);
			if (session instanceof Response) return session;
			if (!session.fullTrust) {
				// `read` (not read_self) is what getDelegationToken requires:
				// the token unlocks reading other members' repos elsewhere.
				const match: SpaceScopeMatch = {
					type: ref.type,
					authority: ref.authority,
					skey: ref.skey,
					action: "read",
				};
				if (!session.allowsSpace(match)) {
					return c.json(
						{
							error: "InsufficientScope",
							message: `Missing required scope: ${spaceScopeNeededFor(match)}`,
						},
						403,
					);
				}
			}
			const token = await createDelegationToken(
				{ iss: env.DID, space: ref.uri, authority: ref.authority },
				await getKeypair(),
			);
			return c.json({ token });
		} catch (err) {
			return spacesErrorResponse(c, err);
		}
	});

	return app;
}

/**
 * Operator-only admin surface for spaces, mounted whenever the bindings
 * exist — deliberately independent of SPACES_ENABLED so `pds spaces reset`
 * and `pds spaces status` still work after the flag is turned off or an
 * alpha schema bump puts the space DOs into their refusing state.
 */
export function createSpacesAdminApp(deps: SpacesAppDeps): Hono {
	const { env } = deps;
	const app = new Hono();

	/** Full-trust operator auth only: AUTH_TOKEN or a non-app-password session. */
	async function requireOperator(c: Context): Promise<Response | null> {
		const auth = c.req.header("Authorization");
		if (!auth?.startsWith("Bearer ")) {
			return c.json(
				{ error: "AuthMissing", message: "Authorization header required" },
				401,
			);
		}
		const token = auth.slice(7);
		if (env.MULTI_TENANT === "true") {
			const expected = env.ADMIN_TOKEN ?? "";
			if (!expected || token.length !== expected.length) {
				return c.json(
					{
						error: "AuthenticationRequired",
						message: "Admin token required",
					},
					401,
				);
			}
			let difference = 0;
			for (let i = 0; i < token.length; i++) {
				difference |= token.charCodeAt(i) ^ expected.charCodeAt(i);
			}
			return difference === 0
				? null
				: c.json(
						{
							error: "AuthenticationRequired",
							message: "Admin token required",
						},
						401,
					);
		}
		if (token === env.AUTH_TOKEN) return null;
		try {
			const payload = await verifyAccessToken(
				token,
				env.JWT_SECRET,
				`did:web:${env.PDS_HOSTNAME}`,
			);
			if (
				payload.sub === env.DID &&
				payload.apf !== true &&
				(await isSessionLive(env, payload))
			) {
				return null;
			}
		} catch {
			// fall through
		}
		return c.json(
			{
				error: "AuthenticationRequired",
				message: "Operator session required",
			},
			401,
		);
	}

	async function listAllIndexEntries(): Promise<
		Array<{ uri: string; isAuthority: boolean; state: string }>
	> {
		const index = getSpaceIndexDO(env);
		const entries: Array<{
			uri: string;
			isAuthority: boolean;
			state: string;
		}> = [];
		let afterUri: string | undefined;
		for (;;) {
			const page = await index.rpcList({ limit: 500, afterUri });
			entries.push(...page.spaces);
			if (!page.hasMore || page.spaces.length === 0) break;
			afterUri = page.spaces[page.spaces.length - 1]!.uri;
		}
		return entries;
	}

	// Flag, schema version, per-space state — feeds `pds spaces status`
	// and the dashboard tab.
	app.get("/xrpc/gg.mk.experimental.getSpacesStatus", async (c) => {
		const denied = await requireOperator(c);
		if (denied) return denied;
		const index = getSpaceIndexDO(env);
		const stats = await index.rpcStats();
		const entries = await listAllIndexEntries();
		const spaces = await Promise.all(
			entries.map(async (entry) => {
				const status = await getSpaceDO(env, entry.uri).rpcStatus();
				return {
					uri: entry.uri,
					role: entry.isAuthority ? "authority" : "writer",
					state: entry.state,
					outdated: status.outdated,
					policy: status.policyType,
					recordCount: status.recordCount,
					memberCount: status.memberCount,
					writerCount: status.writerCount,
				};
			}),
		);
		return c.json({
			enabled: isSpacesEnabled(env),
			schemaVersion: SPACE_SCHEMA_VERSION,
			kem: {
				configured: Boolean(env.SPACES_KEM_KEY),
				...(env.SPACES_KEM_KEY_PUBLIC
					? { didKey: `did:key:${env.SPACES_KEM_KEY_PUBLIC}` }
					: {}),
			},
			encryption: {
				enabled: Boolean(env.SPACES_KEM_KEY),
				algorithm: "AES-256-GCM",
				kdf: "HKDF-SHA256",
				version: 1,
				scope: ["records", "blobs", "writer-state"],
			},
			stats,
			spaces,
		});
	});

	// Wipe all space state: every space DO, the index DO and the space R2
	// prefix. Cannot touch staged/ or public blobs, the account DO or OAuth
	// state — the deletes are scoped by construction.
	app.post("/xrpc/gg.mk.experimental.spacesReset", async (c) => {
		const denied = await requireOperator(c);
		if (denied) return denied;
		const entries = await listAllIndexEntries();
		for (const entry of entries) {
			await getSpaceDO(env, entry.uri).rpcDestroy();
		}
		await getSpaceIndexDO(env).rpcDestroy();

		let blobsDeleted = 0;
		if (env.BLOBS) {
			const prefix = spaceBlobRootPrefix(env.DID);
			let cursor: string | undefined;
			do {
				const listed = await env.BLOBS.list({ prefix, cursor, limit: 500 });
				if (listed.objects.length > 0) {
					await env.BLOBS.delete(listed.objects.map((o) => o.key));
					blobsDeleted += listed.objects.length;
				}
				cursor = listed.truncated ? listed.cursor : undefined;
			} while (cursor);
		}
		return c.json({ spacesDeleted: entries.length, blobsDeleted });
	});

	return app;
}

function spacesErrorResponse(c: Context, err: unknown): Response {
	if (err instanceof InvalidRecordError) {
		return c.json({ error: "InvalidRecord", message: err.message }, 400);
	}
	const parsed = parseSpaceErrorCode(err);
	if (parsed) {
		return c.json(
			{ error: parsed.code, message: parsed.message },
			spaceErrorStatus(parsed.code) as 400,
		);
	}
	throw err;
}
