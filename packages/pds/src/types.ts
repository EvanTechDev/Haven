import type { AuthVariables } from "./middleware/auth";
import type { AccountDurableObject } from "./account-do";
import type { SpaceDurableObject, SpaceIndexDurableObject } from "./spaces";
import type { TenantDirectoryDurableObject } from "./tenant-directory";

/**
 * Data location options for Durable Object placement.
 *
 * - "auto": No location constraint (default, recommended)
 * - "eu": European Union - hard guarantee data never leaves EU
 * - Location hints (best-effort, not guaranteed):
 *   - "wnam": Western North America
 *   - "enam": Eastern North America
 *   - "sam": South America
 *   - "weur": Western Europe
 *   - "eeur": Eastern Europe
 *   - "apac": Asia-Pacific
 *   - "oc": Oceania
 *   - "afr": Africa
 *   - "me": Middle East
 *
 * IMPORTANT: This setting only affects newly-created Durable Objects.
 * Changing this after initial deployment will NOT migrate existing data.
 * To relocate data, you must export and re-import to a new PDS.
 */
export type DataLocation =
	| "auto" // No location constraint (default)
	| "eu" // European Union (jurisdiction - hard guarantee)
	| "wnam" // Western North America (hint)
	| "enam" // Eastern North America (hint)
	| "sam" // South America (hint)
	| "weur" // Western Europe (hint)
	| "eeur" // Eastern Europe (hint)
	| "apac" // Asia-Pacific (hint)
	| "oc" // Oceania (hint)
	| "afr" // Africa (hint)
	| "me"; // Middle East (hint)

/**
 * Environment bindings required by the PDS worker.
 * Consumers must provide these bindings in their wrangler config.
 */
export interface PDSEnv {
	/** Enable invite-managed tenant accounts instead of the legacy static account. */
	MULTI_TENANT?: string;
	/** Secret used to encrypt per-tenant credentials before Durable Object storage. */
	ACCOUNT_ENCRYPTION_KEY?: string;
	/** Admin bearer token for tenant provisioning endpoints. */
	ADMIN_TOKEN?: string;
	/** Durable Object namespace for tenant directory and invitation state. */
	TENANTS?: DurableObjectNamespace<TenantDirectoryDurableObject>;
	/** The account's DID (e.g., did:web:example.com) */
	DID: string;
	/** The account's handle (e.g., alice.example.com) */
	HANDLE: string;
	/** Public hostname of the PDS */
	PDS_HOSTNAME: string;
	HANDLE_DOMAINS?: string;
	/** Per-blob upload ceiling in bytes (default 60 MiB). */
	BLOB_UPLOAD_LIMIT_BYTES?: string;
	/** Per-account tracked-blob quota in bytes (default 10 GiB, 0 = unlimited). */
	BLOB_QUOTA_BYTES?: string;
	/**
	 * Legacy opaque-token scan fallback deadline (epoch ms). Unset or past
	 * means unknown tokens are rejected from the index alone, with no
	 * scan across tenant accounts.
	 */
	TOKEN_SCAN_UNTIL?: string;
	/** Bearer token for write operations */
	AUTH_TOKEN: string;
	/** Private signing key (hex-encoded) */
	SIGNING_KEY: string;
	/** Public signing key (multibase-encoded) */
	SIGNING_KEY_PUBLIC: string;
	/** Secret for signing session JWTs */
	JWT_SECRET: string;
	/** Bcrypt hash of account password */
	PASSWORD_HASH: string;
	/** Durable Object namespace for account storage */
	ACCOUNT: DurableObjectNamespace<AccountDurableObject>;
	/** R2 bucket for blob storage (optional) */
	BLOBS?: R2Bucket;
	/**
	 * Comma-separated relay URLs to send requestCrawl to when a write
	 * commits with no firehose subscriber connected. Defaults to
	 * https://bsky.network
	 */
	RELAYS?: string;
	/**
	 * Atproto spaces (alpha). Unset or anything but "true" disables every
	 * space and memberspace route; they fall through to the proxy like any
	 * unknown method.
	 */
	SPACES_ENABLED?: string;
	/**
	 * The account's `#atproto_kem` P-256 private key (hex), with which the
	 * spaces alpha MACs space data for syncers. Secret.
	 */
	SPACES_KEM_KEY?: string;
	/**
	 * Public half of SPACES_KEM_KEY (multibase), published as the
	 * `#atproto_kem` verification method in the DID document.
	 */
	SPACES_KEM_KEY_PUBLIC?: string;
	/** Durable Object namespace for spaces (one per space URI). */
	SPACES?: DurableObjectNamespace<SpaceDurableObject>;
	/** Durable Object namespace for the space index singleton. */
	SPACES_INDEX?: DurableObjectNamespace<SpaceIndexDurableObject>;
	/** Account email address (optional, used by some clients) */
	EMAIL?: string;
	/** Initial activation state for new accounts (default: true) */
	INITIAL_ACTIVE?: string;
	/**
	 * Data location for Durable Object placement.
	 *
	 * WARNING: DO NOT CHANGE THIS AFTER INITIAL DEPLOYMENT.
	 * This setting only affects newly-created DOs. Changing it will NOT
	 * migrate existing data and may cause issues.
	 *
	 * Options:
	 * - "auto" or unset: No location constraint (default, recommended)
	 * - "eu": European Union - hard guarantee data never leaves EU
	 * - Location hints (best-effort, not guaranteed):
	 *   "wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me"
	 */
	DATA_LOCATION?: DataLocation;
}

/**
 * Base app environment with bindings only.
 * Used for routes that don't require authentication.
 */
export type AppEnv = {
	Bindings: PDSEnv;
};

/**
 * App environment with auth variables.
 * Used for routes that require authentication.
 */
export type AuthedAppEnv = {
	Bindings: PDSEnv;
	Variables: AuthVariables;
};
