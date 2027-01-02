/**
 * Identity XRPC endpoints for outbound migration
 *
 * These endpoints allow migrating FROM Cirrus to another PDS.
 *
 * Flow:
 * 1. New PDS calls requestPlcOperationSignature (after user authenticates)
 * 2. We generate a short XXXXX-XXXXX code, stored hashed
 * 3. User runs `pds migrate-token` CLI to get the token
 * 4. User enters token into new PDS
 * 5. New PDS calls signPlcOperation with token + new endpoint/key
 * 6. We validate token and return signed PLC operation
 * 7. New PDS submits operation to PLC directory
 */
import type { Context } from "hono";
import { Secp256k1Keypair } from "@atproto/crypto";
import {
	CompositeHandleResolver,
	DohJsonHandleResolver,
	WellKnownHandleResolver,
} from "@atcute/identity-resolver";
import { isHandle } from "@atcute/lexicons/syntax";
import type { AccountDurableObject } from "../account-do";
import type { AuthedAppEnv, PDSEnv } from "../types";
import {
	requireIdentityAttr,
	requireIdentityControl,
} from "../middleware/auth";
import { validateClaimableHandle } from "../handle-policy";
import {
	clearPendingPlcOperation,
	resolveLatestPlcOperation,
	storeLastPlcOperation,
	storePendingPlcOperation,
	syncTenantHandle,
} from "../tenant-admin";
import { validateMigrationToken } from "../migration-token";
import { generateUserCode, hashUserCode, normalizeUserCode } from "../codes";
import { isSpacesEnabled } from "../features.js";
import { sendBrandedEmail } from "../email";
import {
	getLatestPlcOperation,
	PlcDirectoryError,
	submitPlcOperation as submitPlcOperationToDirectory,
	signOperation,
	type PlcOperationChanges,
	type SignedPlcOperation,
	type UnsignedPlcOperation,
} from "../plc";

/**
 * Wrapper that always uses globalThis.fetch so it can be mocked in tests.
 * @atcute resolvers capture the fetch reference at construction time.
 */
const stubbableFetch: typeof fetch = (input, init) =>
	globalThis.fetch(input, init);

// DNS first, then /.well-known/atproto-did, matching the reference PDS.
const handleResolver = new CompositeHandleResolver({
	strategy: "dns-first",
	methods: {
		dns: new DohJsonHandleResolver({
			dohUrl: "https://cloudflare-dns.com/dns-query",
			fetch: stubbableFetch,
		}),
		http: new WellKnownHandleResolver({ fetch: stubbableFetch }),
	},
});

/**
 * Get the account's current handle: the one set by updateHandle, or the
 * HANDLE var if it has not been changed.
 */
export function getHandle(
	env: PDSEnv,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<string> {
	return accountDO.account().getHandle(env.HANDLE);
}

const PLC_TOKEN_TTL_MS = 15 * 60 * 1000;

/** Mint a PLC signature code and store its hash on the account. */
async function mintPlcToken(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<string> {
	const token = generateUserCode();
	await accountDO
		.account()
		.putEmailToken(
			await hashUserCode(token),
			"plc_operation",
			c.env.DID,
			"",
			Date.now() + PLC_TOKEN_TTL_MS,
		);
	return token;
}

/**
 * Resolve a handle to a DID: the account's own handle directly, any other
 * by DNS TXT, then /.well-known/atproto-did. Resolving here rather than at
 * the AppView means OAuth sessions need no rpc: scope for it, as on the
 * reference PDS.
 *
 * Endpoint: GET com.atproto.identity.resolveHandle
 */
export async function resolveHandle(
	c: Context<{ Bindings: PDSEnv }>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const param = c.req.query("handle");
	if (!param) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: handle",
			},
			400,
		);
	}

	const handle = param.toLowerCase();
	if (!isHandle(handle)) {
		return c.json(
			{ error: "InvalidHandle", message: `Invalid handle: ${handle}` },
			400,
		);
	}

	// Local account (when one is resolved for this request) answers
	// directly; external handles resolve via DNS/well-known and must
	// not touch an unconfigured account DO.
	if (
		c.env.DID &&
		handle === (await getHandle(c.env, accountDO)).toLowerCase()
	) {
		return c.json({ did: c.env.DID });
	}

	const did = await handleResolver
		.resolve(handle, { signal: AbortSignal.timeout(3000) })
		.catch(() => null);
	if (!did) {
		return c.json(
			{ error: "InvalidRequest", message: "Unable to resolve handle" },
			400,
		);
	}
	return c.json({ did });
}

/**
 * Build the DID document for the local account.
 *
 * Served by /.well-known/did.json.
 */
export function buildDidDocument(env: PDSEnv, handle: string) {
	return {
		"@context": [
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/multikey/v1",
			"https://w3id.org/security/suites/secp256k1-2019/v1",
		],
		id: env.DID,
		alsoKnownAs: [`at://${handle}`],
		verificationMethod: [
			{
				id: `${env.DID}#atproto`,
				type: "Multikey",
				controller: env.DID,
				publicKeyMultibase: env.SIGNING_KEY_PUBLIC,
			},
			// Spaces alpha: the P-256 key syncers derive MAC secrets against.
			// The space host is #atproto_pds and space tokens are signed with
			// #atproto, like any other account, so this is the only spaces
			// entry.
			...(isSpacesEnabled(env) && env.SPACES_KEM_KEY_PUBLIC
				? [
						{
							id: `${env.DID}#atproto_kem`,
							type: "Multikey",
							controller: env.DID,
							publicKeyMultibase: env.SPACES_KEM_KEY_PUBLIC,
						},
					]
				: []),
		],
		service: [
			{
				id: "#atproto_pds",
				type: "AtprotoPersonalDataServer",
				serviceEndpoint: `https://${env.PDS_HOSTNAME}`,
			},
		],
	};
}

/**
 * Return recommended PLC credentials for the current account.
 *
 * Used by other PDSes during an inbound migration to discover the
 * keys / services they should attach to a new PLC operation.
 *
 * Endpoint: GET com.atproto.identity.getRecommendedDidCredentials
 */
export async function getRecommendedDidCredentials(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const forbidden = requireIdentityAttr(c, "*");
	if (forbidden) return forbidden;
	const keypair = await Secp256k1Keypair.import(c.env.SIGNING_KEY);
	const signingKey = keypair.did();
	const handle = await getHandle(c.env, accountDO);

	return c.json({
		rotationKeys: [signingKey],
		alsoKnownAs: [`at://${handle}`],
		verificationMethods: {
			atproto: signingKey,
			// Carried through a migration so space data stays verifiable.
			...(c.env.SPACES_KEM_KEY_PUBLIC
				? { atproto_kem: `did:key:${c.env.SPACES_KEM_KEY_PUBLIC}` }
				: {}),
		},
		services: {
			atproto_pds: {
				type: "AtprotoPersonalDataServer",
				endpoint: `https://${c.env.PDS_HOSTNAME}`,
			},
		},
	});
}

/**
 * Request a PLC operation signature for outbound migration.
 *
 * Like the reference PDS, this emails a short-lived token to the
 * account's email address when a mail provider (Resend) is
 * configured. Without one no email can be sent; the token is then
 * available via the `pds migrate-token` CLI or, in multi-tenant
 * mode, from the operator via GET /admin/accounts/plc-token.
 * Migration clients wait for the email either way, so success is
 * returned in both cases.
 *
 * Endpoint: POST com.atproto.identity.requestPlcOperationSignature
 */
export async function requestPlcOperationSignature(
	c: Context<AuthedAppEnv>,
	accountDO?: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const forbidden = requireIdentityControl(c);
	if (forbidden) return forbidden;
	if (accountDO && (c.env.RESEND_API_KEY || c.env.EMAIL_API_KEY)) {
		const email =
			(await accountDO
				.account()
				.getEmail()
				.catch(() => null)) ??
			c.env.EMAIL ??
			null;
		if (email) {
			const token = await mintPlcToken(c, accountDO);
			await sendBrandedEmail(
				c.env,
				email,
				"PLC operation signature token",
				[
					`A PLC operation signature was requested for your account (${c.env.HANDLE}) on ${c.env.PDS_HOSTNAME}.`,
					"",
					"Enter this token in the migration tool to authorize moving your identity:",
					"",
					token,
					"",
					"The token expires in 15 minutes. If you did not request this, ignore this email.",
				].join("\n"),
			).catch((error) => console.error("PLC token email failed:", error));
		}
	}
	return new Response(null, { status: 200 });
}

/**
 * Sign a PLC operation with this PDS's signing key.
 *
 * Validates the migration token and returns a signed PLC operation that
 * applies the requested changes to the current PLC state. Used by a new PDS
 * during outbound migration, and by `pds rotation-keys`. The signing key
 * must be one of the DID's rotation keys, or plc.directory would reject
 * the operation.
 *
 * Endpoint: POST com.atproto.identity.signPlcOperation
 */
export async function signPlcOperation(
	c: Context<AuthedAppEnv>,
	accountDO?: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const forbidden = requireIdentityControl(c);
	if (forbidden) return forbidden;

	const body = await c.req
		.json<PlcOperationChanges & { token?: string }>()
		.catch(() => ({}) as PlcOperationChanges & { token?: string });

	const { token } = body;

	if (!token) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: token",
			},
			400,
		);
	}

	// Validate the code: server-stored XXXXX-XXXXX first, legacy
	// stateless HMAC tokens (issued before the format change) until
	// they expire.
	const consumed = accountDO
		? await accountDO
				.account()
				.consumeEmailToken(
					await hashUserCode(normalizeUserCode(token)),
					"plc_operation",
				)
		: null;
	const payload =
		consumed?.did === c.env.DID
			? { did: c.env.DID }
			: await validateMigrationToken(token, c.env.DID, c.env.JWT_SECRET);

	if (!payload) {
		return c.json(
			{
				error: "InvalidToken",
				message: "Invalid or expired migration token",
			},
			400,
		);
	}

	// Get current PLC state to build the update. In multi-tenant mode
	// this falls back to the last operation cached in the tenant
	// config when plc.directory is blocked from the Worker (a
	// Slingshot mini-doc has no prev CID or rotation keys to build
	// from); single-tenant fetches the directory directly.
	const currentOp =
		c.env.MULTI_TENANT === "true"
			? await resolveLatestPlcOperation(c.env, c.env.DID)
			: await getLatestPlcOperation(c.env.DID);
	if (!currentOp || currentOp.operation.type !== "plc_operation") {
		return c.json(
			{
				error: "InternalServerError",
				message: "Could not fetch current PLC state",
			},
			500,
		);
	}

	const keypair = await Secp256k1Keypair.import(c.env.SIGNING_KEY);
	if (!currentOp.operation.rotationKeys.includes(keypair.did())) {
		return c.json(
			{
				error: "InvalidRequest",
				message: `This PDS's signing key is not a rotation key for ${c.env.DID}, so it cannot sign identity changes. Run "pds rotation-keys" to give it control, or sign the operation with a rotation key you hold.`,
			},
			400,
		);
	}

	// Build the new operation, merging current state with requested changes
	const newOp: UnsignedPlcOperation = {
		type: "plc_operation",
		prev: currentOp.cid,
		rotationKeys: body.rotationKeys ?? currentOp.operation.rotationKeys,
		alsoKnownAs: body.alsoKnownAs ?? currentOp.operation.alsoKnownAs,
		verificationMethods:
			body.verificationMethods ?? currentOp.operation.verificationMethods,
		services: body.services ?? currentOp.operation.services,
	};

	const signedOp = await signOperation(newOp, keypair);

	return c.json({ operation: signedOp });
}

/**
 * Submit a signed PLC operation to the PLC directory.
 *
 * Forwards an already-signed operation (e.g. one produced by
 * signPlcOperation) to plc.directory on the user's behalf, so
 * migration clients don't have to talk to the directory themselves.
 *
 * Endpoint: POST com.atproto.identity.submitPlcOperation
 */
export async function submitPlcOperation(
	c: Context<AuthedAppEnv>,
): Promise<Response> {
	const forbidden = requireIdentityControl(c);
	if (forbidden) return forbidden;
	const body = await c.req
		.json<{ operation?: SignedPlcOperation }>()
		.catch(() => ({}) as { operation?: SignedPlcOperation });

	const { operation } = body;

	if (!operation) {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: operation",
			},
			400,
		);
	}

	try {
		// Shared submitter: retries transient failures and only treats
		// a plain-text "OK" body as success. Worker egress to
		// plc.directory is regularly blocked by its Cloudflare front
		// (525s and 200 block pages), which a single fetch here used
		// to report as "PLC directory rejected the operation".
		await submitPlcOperationToDirectory(c.env.DID, operation);
	} catch (error) {
		console.error("PLC submit failed:", error);
		// A transient failure (525 from plc.directory's Cloudflare
		// front to Worker egress, rate limit, network) says nothing
		// about the operation: it is signed and stays valid. Retain
		// it as pending and report success so the migration client
		// proceeds to activateAccount instead of wedging on the last
		// step; the operator's external submitter (GET
		// /admin/plc-pending) lands it from a network the directory
		// accepts, then confirms via
		// POST /admin/accounts/plc-pending/confirm. Only a genuine
		// directory rejection (bad signature, stale prev) is an
		// error the caller must see.
		if (
			c.env.MULTI_TENANT === "true" &&
			error instanceof PlcDirectoryError &&
			error.transient
		) {
			try {
				await storePendingPlcOperation(c.env, c.env.DID, operation);
				return new Response(null, { status: 200 });
			} catch (storeError) {
				console.error("Retaining PLC operation failed:", storeError);
			}
		}
		return c.json(
			{
				error: "PlcDirectoryError",
				message: `PLC directory rejected the operation: ${
					error instanceof Error ? error.message : String(error)
				}`,
			},
			502,
		);
	}
	if (c.env.MULTI_TENANT === "true") {
		// Cache the landed operation so the next signPlcOperation has
		// its prev CID even if plc.directory is unreachable then.
		await storeLastPlcOperation(c.env, c.env.DID, operation).catch(() => {});
		await clearPendingPlcOperation(c.env, c.env.DID).catch(() => {});
	}

	return new Response(null, { status: 200 });
}

/**
 * Change the account's handle.
 *
 * The new handle must already resolve to this DID (via DNS TXT or
 * /.well-known/atproto-did). For did:plc accounts the handle is written to
 * alsoKnownAs in the PLC directory, which needs our signing key to be a
 * rotation key unless the directory already has it; for did:web accounts
 * the served DID document reads the stored handle. An identity event then
 * tells relays and AppViews to re-verify it.
 *
 * Endpoint: POST com.atproto.identity.updateHandle
 */
export async function updateHandle(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const forbidden = requireIdentityAttr(c, "handle");
	if (forbidden) return forbidden;

	const body = await c.req
		.json<{ handle?: unknown }>()
		.catch(() => ({}) as { handle?: unknown });
	if (typeof body.handle !== "string") {
		return c.json(
			{
				error: "InvalidRequest",
				message: "Missing required parameter: handle",
			},
			400,
		);
	}
	const handle = body.handle.toLowerCase();
	// Reserved names (the PDS hostname, handle-domain roots, admin/www
	// labels, multi-level names under served domains) can never be
	// claimed — including via the well-known shortcut the old code had
	// for the PDS hostname itself.
	const claimError = validateClaimableHandle(c.env, handle);
	if (claimError) {
		return c.json({ error: "InvalidHandle", message: claimError }, 400);
	}

	const resolved = await handleResolver
		.resolve(handle as `${string}.${string}`, {
			signal: AbortSignal.timeout(10000),
		})
		.catch(() => null);
	if (resolved !== c.env.DID) {
		return c.json(
			{
				error: "InvalidRequest",
				message: `Handle ${handle} does not resolve to this account. Add a DNS TXT record for _atproto.${handle} with the value "did=${c.env.DID}", or serve the DID at https://${handle}/.well-known/atproto-did.`,
			},
			400,
		);
	}

	if (c.env.DID.startsWith("did:plc:")) {
		const error = await updatePlcHandle(c, handle);
		if (error) return error;
	}

	// Directory first (unique-constraint arbitrates races between
	// tenants claiming the same handle), then the account record.
	if (c.env.MULTI_TENANT === "true") {
		const synced = await syncTenantHandle(c.env, c.env.DID, handle);
		if (!synced) {
			return c.json(
				{ error: "HandleNotAvailable", message: "Handle is already taken" },
				409,
			);
		}
	}
	await accountDO.account().setHandle(handle, c.env.HANDLE);
	await accountDO.repo().emitIdentityEvent(handle);

	return new Response(null, { status: 200 });
}

/**
 * Write the handle to alsoKnownAs in the PLC directory, replacing the
 * existing at:// entry. Does nothing if the directory already has it.
 * Returns an error response on failure, or null on success.
 */
async function updatePlcHandle(
	c: Context<AuthedAppEnv>,
	handle: string,
): Promise<Response | null> {
	const current =
		c.env.MULTI_TENANT === "true"
			? await resolveLatestPlcOperation(c.env, c.env.DID)
			: await getLatestPlcOperation(c.env.DID);
	if (!current || current.operation.type !== "plc_operation") {
		return c.json(
			{
				error: "InternalServerError",
				message: "Could not fetch current PLC state",
			},
			500,
		);
	}

	const { operation } = current;
	const aka = `at://${handle}`;
	const akaIndex = operation.alsoKnownAs.findIndex((uri) =>
		uri.startsWith("at://"),
	);
	if (operation.alsoKnownAs[akaIndex] === aka) return null;

	const keypair = await Secp256k1Keypair.import(c.env.SIGNING_KEY);
	if (!operation.rotationKeys.includes(keypair.did())) {
		return c.json(
			{
				error: "InvalidRequest",
				message: `This PDS's signing key is not a rotation key for ${c.env.DID}, so it cannot update the handle in the PLC directory. Run "pds rotation-keys" to give it control, or set alsoKnownAs to ${aka} with a rotation key you hold, then try again.`,
			},
			400,
		);
	}

	// Replace the first at:// entry, which is the one handles are verified
	// against, and drop any other copy of the new handle.
	const alsoKnownAs =
		akaIndex < 0
			? [aka, ...operation.alsoKnownAs]
			: operation.alsoKnownAs
					.map((uri, i) => (i === akaIndex ? aka : uri))
					.filter((uri, i) => uri !== aka || i === akaIndex);

	const signedOp = await signOperation(
		{
			type: "plc_operation",
			prev: current.cid,
			rotationKeys: operation.rotationKeys,
			verificationMethods: operation.verificationMethods,
			alsoKnownAs,
			services: operation.services,
		},
		keypair,
	);

	try {
		// Shared submitter: retries, plain-text "OK" confirmation, and
		// already-landed detection, instead of one bare fetch into
		// plc.directory's Cloudflare front.
		await submitPlcOperationToDirectory(c.env.DID, signedOp);
	} catch (error) {
		if (c.env.MULTI_TENANT === "true") {
			await storePendingPlcOperation(c.env, c.env.DID, signedOp).catch(
				() => {},
			);
		}
		return c.json(
			{
				error: "PlcDirectoryError",
				message:
					error instanceof Error
						? error.message
						: "PLC directory submission failed",
			},
			502,
		);
	}
	if (c.env.MULTI_TENANT === "true") {
		await storeLastPlcOperation(c.env, c.env.DID, signedOp).catch(() => {});
	}

	return null;
}

/**
 * Generate a migration token for the CLI.
 *
 * This endpoint allows the CLI to generate a token that can be used
 * to complete an outbound migration without requiring the secret
 * to be available client-side.
 *
 * Endpoint: GET gg.mk.experimental.getMigrationToken
 */
export async function getMigrationToken(
	c: Context<AuthedAppEnv>,
	accountDO: DurableObjectStub<AccountDurableObject>,
): Promise<Response> {
	const forbidden = requireIdentityControl(c);
	if (forbidden) return forbidden;

	const token = await mintPlcToken(c, accountDO);
	return c.json({ token });
}
