#!/usr/bin/env node
/**
 * PDS CLI - Setup and management for AT Protocol PDS on Cloudflare Workers
 */
import { defineCommand, runMain } from "citty";
import { secretCommand } from "./commands/secret/index.js";
import { passkeyCommand } from "./commands/passkey/index.js";
import { appPasswordCommand } from "./commands/app-password/index.js";
import { initCommand } from "./commands/init.js";
import { migrateCommand } from "./commands/migrate.js";
import { migrateTokenCommand } from "./commands/migrate-token.js";
import { identityCommand } from "./commands/identity.js";
import { rotationKeysCommand } from "./commands/rotation-keys.js";
import { activateCommand } from "./commands/activate.js";
import { deactivateCommand } from "./commands/deactivate.js";
import { statusCommand } from "./commands/status.js";
import { emitIdentityCommand } from "./commands/emit-identity.js";
import { dashboardCommand } from "./commands/dashboard.js";
import { spacesCommand } from "./commands/spaces.js";
import { adminCommand } from "./commands/admin.js";
import { totpCommand } from "./commands/totp.js";
import { backupCommand } from "./commands/backup.js";
import { restoreCommand } from "./commands/restore.js";

const main = defineCommand({
	meta: {
		name: "pds",
		version: "0.0.0",
		description: "AT Protocol PDS setup and management CLI",
	},
	subCommands: {
		init: initCommand,
		secret: secretCommand,
		passkey: passkeyCommand,
		"app-password": appPasswordCommand,
		migrate: migrateCommand,
		"migrate-token": migrateTokenCommand,
		identity: identityCommand,
		"rotation-keys": rotationKeysCommand,
		activate: activateCommand,
		deactivate: deactivateCommand,
		status: statusCommand,
		"emit-identity": emitIdentityCommand,
		dashboard: dashboardCommand,
		spaces: spacesCommand,
		admin: adminCommand,
		totp: totpCommand,
		backup: backupCommand,
		restore: restoreCommand,
	},
});

runMain(main);
