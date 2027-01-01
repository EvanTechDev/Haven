import type { PDSEnv } from "./types.js";

/**
 * Whether the Spaces surface is enabled.
 *
 * Official atproto PDS always serves Spaces, and clients such as Inbox use
 * that expectation to decide whether an account can open private Spaces.
 * Cirrus therefore enables Spaces by default (matching the template's
 * pre-provisioned SPACES/SPACES_INDEX bindings) and only turns them off when
 * SPACES_ENABLED is explicitly "false".
 */
export function isSpacesEnabled(env: Pick<PDSEnv, "SPACES_ENABLED">): boolean {
	return env.SPACES_ENABLED !== "false";
}
