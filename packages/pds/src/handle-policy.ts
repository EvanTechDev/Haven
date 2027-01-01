import { isHandle } from "@atcute/lexicons/syntax";
import type { PDSEnv } from "./types";

/**
 * Labels that may never be claimed as a tenant handle under a domain this
 * PDS serves handles for. Claiming one would let a tenant impersonate the
 * operator's own services (the PDS hostname itself, admin/www endpoints,
 * mail, relay, …) in handle resolution and in users' clients.
 */
export const RESERVED_HANDLE_LABELS = new Set([
	"pds",
	"admin",
	"administrator",
	"www",
	"api",
	"app",
	"auth",
	"oauth",
	"login",
	"account",
	"accounts",
	"mail",
	"smtp",
	"imap",
	"relay",
	"bsky",
	"bluesky",
	"atproto",
	"cirrus",
	"support",
	"abuse",
	"security",
	"root",
	"system",
	"operator",
	"moderation",
	"labeler",
	"feed",
	"video",
	"chat",
	"plc",
	"did",
	"handle",
	"well-known",
	"static",
	"assets",
	"cdn",
	"ns1",
	"ns2",
	"mx",
	"ftp",
	"ssh",
	"vpn",
	"dev",
	"test",
	"staging",
	"internal",
]);

const DISALLOWED_TLDS = [
	".local",
	".arpa",
	".invalid",
	".localhost",
	".internal",
	".example",
	".alt",
	".onion",
];

/** Domains under which tenant handles may be created. */
export function handleDomains(env: PDSEnv): string[] {
	if (env.HANDLE_DOMAINS) {
		return env.HANDLE_DOMAINS.split(",")
			.map((d) => d.trim().toLowerCase())
			.filter(Boolean);
	}
	const host = env.PDS_HOSTNAME.toLowerCase();
	const parent = host.split(".").slice(1).join(".");
	return parent ? [parent] : [host];
}

/**
 * Validate a handle a tenant wants to claim (creation or updateHandle).
 * Returns an error message, or null when the handle may be claimed.
 *
 * Rules beyond handle syntax:
 * - never the PDS hostname, a subdomain of it, or a handle domain itself
 *   (e.g. `xyehr.cn` when handles are served under it);
 * - under a handle domain, exactly one label, and that label must not be
 *   reserved — multi-level names (`a.b.xyehr.cn`) would let one tenant
 *   squat a whole subtree and shadow other tenants' resolution;
 * - handles on the tenant's own external domain are otherwise allowed
 *   (ownership is proven by DNS TXT / well-known resolution elsewhere).
 */
export function validateClaimableHandle(
	env: PDSEnv,
	rawHandle: string,
): string | null {
	const handle = rawHandle.toLowerCase();
	if (!isHandle(handle)) return "Invalid handle format";
	if (DISALLOWED_TLDS.some((tld) => handle.endsWith(tld))) {
		return "Handle TLD is invalid or disallowed";
	}
	const pdsHost = env.PDS_HOSTNAME.toLowerCase();
	if (handle === pdsHost || handle.endsWith(`.${pdsHost}`)) {
		return "Handle is reserved";
	}
	for (const domain of handleDomains(env)) {
		if (handle === domain) return "Handle is reserved";
		if (handle.endsWith(`.${domain}`)) {
			const label = handle.slice(0, -(domain.length + 1));
			if (label.includes(".")) {
				return "Handles under this domain must be a single label";
			}
			if (RESERVED_HANDLE_LABELS.has(label)) {
				return "Handle is reserved";
			}
		}
	}
	return null;
}
