import { RpcTarget } from "cloudflare:workers";

/**
 * Convert SQLite's `datetime('now')` output ("YYYY-MM-DD HH:MM:SS" in UTC) to
 * an RFC 3339 / ISO 8601 string for lexicon-compliant API responses. Returns
 * the input unchanged when it already parses as a date (e.g. ISO strings
 * written by application code).
 */
function sqliteDatetimeToIso(value: string): string {
	if (value.includes("T")) return value;
	const iso = value.replace(" ", "T") + "Z";
	const date = new Date(iso);
	if (Number.isNaN(date.getTime())) return value;
	return date.toISOString();
}

/**
 * SQLite-backed storage for person-account data: preferences, email,
 * handle, passkeys, and app passwords. Shares the Durable Object's SQLite
 * database with SqliteRepoStorage; the email accessors read the email column
 * of the repo_state table, whose schema SqliteRepoStorage owns.
 *
 * Extends RpcTarget so the Durable Object can hand it to the Worker as a
 * stub (via account()) — callers invoke store methods directly over RPC.
 */
export class AccountStore extends RpcTarget {
	constructor(private sql: SqlStorage) {
		super();
	}

	initSchema(): void {
		this.sql.exec(`
			-- User preferences (single row, stores JSON array)
			CREATE TABLE IF NOT EXISTS preferences (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				data TEXT NOT NULL DEFAULT '[]'
			);

			-- Initialize with empty preferences array if not exists
			INSERT OR IGNORE INTO preferences (id, data) VALUES (1, '[]');

			-- Passkey credentials (WebAuthn)
			CREATE TABLE IF NOT EXISTS passkeys (
				credential_id TEXT PRIMARY KEY,
				public_key BLOB NOT NULL,
				counter INTEGER NOT NULL DEFAULT 0,
				name TEXT,
				created_at TEXT NOT NULL DEFAULT (datetime('now')),
				last_used_at TEXT
			);

			-- Passkey registration tokens (short-lived, 10 min TTL)
			CREATE TABLE IF NOT EXISTS passkey_tokens (
				token TEXT PRIMARY KEY,
				challenge TEXT NOT NULL,
				expires_at INTEGER NOT NULL,
				name TEXT
			);

			-- App passwords (AT Protocol com.atproto.server.createAppPassword)
			CREATE TABLE IF NOT EXISTS app_passwords (
				name TEXT PRIMARY KEY,
				password_hash TEXT NOT NULL,
				created_at TEXT NOT NULL DEFAULT (datetime('now'))
			);

			-- Handle set via com.atproto.identity.updateHandle (single row).
			-- env_handle records the HANDLE var it replaced, so a later
			-- change to HANDLE takes precedence again.
			-- Server-side session records: every session JWT (access and
			-- refresh) carries a jti recorded here, grouped by sid (one
			-- login). Revocation deletes/flags rows; verification requires
			-- a live row, so logout, refresh rotation, app-password
			-- revocation and password resets actually invalidate tokens
			-- instead of waiting for JWT expiry.
			CREATE TABLE IF NOT EXISTS sessions (
				jti TEXT PRIMARY KEY,
				sid TEXT NOT NULL,
				kind TEXT NOT NULL,
				app_password_name TEXT,
				expires_at INTEGER NOT NULL,
				revoked INTEGER NOT NULL DEFAULT 0,
				created_at INTEGER NOT NULL
			);
			CREATE INDEX IF NOT EXISTS idx_sessions_sid ON sessions(sid);
			CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

			CREATE TABLE IF NOT EXISTS account_handle (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				handle TEXT NOT NULL,
				env_handle TEXT NOT NULL
			);

			-- TOTP two-factor state (single row). secret_encrypted holds the
			-- sealed (AES-GCM) base32 secret; pending_secret_encrypted is an
			-- enrollment in progress that only becomes active after the user
			-- proves possession with a valid code. last_used_step is the
			-- replay guard: codes at or below it are refused.
			CREATE TABLE IF NOT EXISTS totp_state (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				secret_encrypted TEXT,
				pending_secret_encrypted TEXT,
				pending_expires_at INTEGER,
				enabled INTEGER NOT NULL DEFAULT 0,
				last_used_step INTEGER NOT NULL DEFAULT 0,
				failed_attempts INTEGER NOT NULL DEFAULT 0,
				locked_until INTEGER NOT NULL DEFAULT 0,
				enabled_at INTEGER
			);
			INSERT OR IGNORE INTO totp_state (id) VALUES (1);

			-- One-time TOTP backup codes, SHA-256 hashes only.
			CREATE TABLE IF NOT EXISTS totp_backup_codes (
				code_hash TEXT PRIMARY KEY,
				used_at INTEGER
			);

			-- Password override written by resetPassword (bcrypt hash).
			CREATE TABLE IF NOT EXISTS account_password (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				password_hash TEXT NOT NULL
			);

			-- Email verification / password reset / account deletion tokens.
			CREATE TABLE IF NOT EXISTS email_tokens (
				token_hash TEXT PRIMARY KEY,
				kind TEXT NOT NULL,
				did TEXT NOT NULL,
				email TEXT NOT NULL,
				expires_at INTEGER NOT NULL,
				used_at INTEGER
			);

			-- Standard invite codes with reusable use counts.
			CREATE TABLE IF NOT EXISTS invite_codes (
				code TEXT PRIMARY KEY,
				use_count INTEGER NOT NULL,
				uses INTEGER NOT NULL DEFAULT 0,
				for_account TEXT,
				created_by TEXT NOT NULL,
				created_at TEXT NOT NULL,
				disabled INTEGER NOT NULL DEFAULT 0
			);

			-- Reserved signing/KEM keys created by reserveSigningKey/reserveKemKey.
			CREATE TABLE IF NOT EXISTS reserved_keys (
				kind TEXT NOT NULL,
				did TEXT NOT NULL,
				private_key TEXT NOT NULL,
				public_key TEXT NOT NULL,
				created_at TEXT NOT NULL,
				PRIMARY KEY (kind, did)
			);

			-- Account-level flags used by the standard admin API.
			CREATE TABLE IF NOT EXISTS account_settings (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				invites_disabled INTEGER NOT NULL DEFAULT 0,
				email_confirmed INTEGER NOT NULL DEFAULT 1,
				takedown_status TEXT
			);
			INSERT OR IGNORE INTO account_settings (id) VALUES (1);
		`);
		// App-password granular scope (NULL = legacy full trust).
		const apCols = this.sql
			.exec("PRAGMA table_info(app_passwords)")
			.toArray()
			.map((r) => r.name as string);
		if (!apCols.includes("scope")) {
			this.sql.exec("ALTER TABLE app_passwords ADD COLUMN scope TEXT");
		}
	}

	// ============================================
	// Handle Methods
	// ============================================

	/**
	 * Get the account's current handle. Returns the handle stored by
	 * updateHandle, unless the HANDLE var has changed since it was stored,
	 * in which case the var wins.
	 */
	getHandle(envHandle: string): string {
		const rows = this.sql
			.exec("SELECT handle, env_handle FROM account_handle WHERE id = 1")
			.toArray();
		const row = rows[0];
		if (!row || row.env_handle !== envHandle) return envHandle;
		return row.handle as string;
	}

	/**
	 * Store a new handle, overriding the HANDLE var.
	 */
	setHandle(handle: string, envHandle: string): void {
		this.sql.exec(
			`INSERT OR REPLACE INTO account_handle (id, handle, env_handle) VALUES (1, ?, ?)`,
			handle,
			envHandle,
		);
	}

	/**
	 * Get user preferences.
	 */
	async getPreferences(): Promise<unknown[]> {
		const rows = this.sql
			.exec("SELECT data FROM preferences WHERE id = 1")
			.toArray();
		if (rows.length === 0 || !rows[0]?.data) {
			return [];
		}
		const data = rows[0]!.data as string;
		try {
			return JSON.parse(data);
		} catch {
			return [];
		}
	}

	/**
	 * Update user preferences.
	 */
	async putPreferences(preferences: unknown[]): Promise<void> {
		const data = JSON.stringify(preferences);
		this.sql.exec("UPDATE preferences SET data = ? WHERE id = 1", data);
	}

	/**
	 * Get the stored email address.
	 */
	getEmail(): string | null {
		const rows = this.sql
			.exec("SELECT email FROM repo_state WHERE id = 1")
			.toArray();
		return rows.length > 0 ? ((rows[0]!.email as string) ?? null) : null;
	}

	/**
	 * Set the email address.
	 */
	setEmail(email: string): void {
		this.sql.exec("UPDATE repo_state SET email = ? WHERE id = 1", email);
	}

	// ============================================
	// Password override, email tokens, invites, admin settings
	// ============================================

	getPasswordHash(): string | null {
		const row = this.sql
			.exec("SELECT password_hash FROM account_password WHERE id = 1")
			.toArray()[0];
		return row ? (row.password_hash as string) : null;
	}

	setPasswordHash(passwordHash: string): void {
		this.sql.exec(
			`INSERT INTO account_password (id, password_hash) VALUES (1, ?)
			 ON CONFLICT (id) DO UPDATE SET password_hash = excluded.password_hash`,
			passwordHash,
		);
	}

	putEmailToken(
		tokenHash: string,
		kind: string,
		did: string,
		email: string,
		expiresAt: number,
	): void {
		this.sql.exec(
			"INSERT OR REPLACE INTO email_tokens (token_hash, kind, did, email, expires_at, used_at) VALUES (?, ?, ?, ?, ?, NULL)",
			tokenHash,
			kind,
			did,
			email,
			expiresAt,
		);
	}

	consumeEmailToken(
		tokenHash: string,
		kind: string,
	): { did: string; email: string } | null {
		const now = Date.now();
		const row = this.sql
			.exec(
				"SELECT did, email FROM email_tokens WHERE token_hash = ? AND kind = ? AND used_at IS NULL AND expires_at > ?",
				tokenHash,
				kind,
				now,
			)
			.toArray()[0];
		if (!row) return null;
		this.sql.exec(
			"UPDATE email_tokens SET used_at = ? WHERE token_hash = ?",
			now,
			tokenHash,
		);
		return { did: row.did as string, email: row.email as string };
	}

	putReservedKey(
		kind: string,
		did: string,
		privateKey: string,
		publicKey: string,
	): void {
		this.sql.exec(
			`INSERT INTO reserved_keys (kind, did, private_key, public_key, created_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT (kind, did) DO UPDATE SET private_key = excluded.private_key, public_key = excluded.public_key, created_at = excluded.created_at`,
			kind,
			did,
			privateKey,
			publicKey,
			new Date().toISOString(),
		);
	}

	getReservedKey(
		kind: string,
		did: string,
	): { privateKey: string; publicKey: string } | null {
		const row = this.sql
			.exec(
				"SELECT private_key, public_key FROM reserved_keys WHERE kind = ? AND did = ?",
				kind,
				did,
			)
			.toArray()[0];
		return row
			? {
					privateKey: row.private_key as string,
					publicKey: row.public_key as string,
				}
			: null;
	}

	getAccountSettings(): {
		invitesDisabled: boolean;
		emailConfirmed: boolean;
		takedownStatus: string | null;
	} {
		const row = this.sql
			.exec(
				"SELECT invites_disabled, email_confirmed, takedown_status FROM account_settings WHERE id = 1",
			)
			.toArray()[0];
		return {
			invitesDisabled: Number(row?.invites_disabled ?? 0) === 1,
			emailConfirmed: Number(row?.email_confirmed ?? 1) === 1,
			takedownStatus: (row?.takedown_status as string | null) ?? null,
		};
	}

	setAccountSettings(settings: {
		invitesDisabled?: boolean;
		emailConfirmed?: boolean;
		takedownStatus?: string | null;
	}): void {
		const current = this.getAccountSettings();
		this.sql.exec(
			`UPDATE account_settings SET invites_disabled = ?, email_confirmed = ?, takedown_status = ? WHERE id = 1`,
			(settings.invitesDisabled ?? current.invitesDisabled) ? 1 : 0,
			(settings.emailConfirmed ?? current.emailConfirmed) ? 1 : 0,
			settings.takedownStatus !== undefined
				? settings.takedownStatus
				: current.takedownStatus,
		);
	}

	createInviteCode(
		code: string,
		useCount: number,
		forAccount: string | null,
		createdBy: string,
	): void {
		this.sql.exec(
			"INSERT INTO invite_codes (code, use_count, uses, for_account, created_by, created_at, disabled) VALUES (?, ?, 0, ?, ?, ?, 0)",
			code,
			useCount,
			forAccount,
			createdBy,
			new Date().toISOString(),
		);
	}

	useInviteCode(code: string): boolean {
		const row = this.sql
			.exec(
				"SELECT use_count, uses, disabled FROM invite_codes WHERE code = ?",
				code,
			)
			.toArray()[0];
		if (
			!row ||
			Number(row.disabled) === 1 ||
			Number(row.uses) >= Number(row.use_count)
		) {
			return false;
		}
		this.sql.exec(
			"UPDATE invite_codes SET uses = uses + 1 WHERE code = ?",
			code,
		);
		return true;
	}

	listInviteCodes(): Array<{
		code: string;
		useCount: number;
		uses: number;
		forAccount: string | null;
		disabled: boolean;
		createdAt: string;
	}> {
		return this.sql
			.exec(
				"SELECT code, use_count, uses, for_account, disabled, created_at FROM invite_codes ORDER BY created_at DESC",
			)
			.toArray()
			.map((row) => ({
				code: row.code as string,
				useCount: row.use_count as number,
				uses: row.uses as number,
				forAccount: (row.for_account as string | null) ?? null,
				disabled: Number(row.disabled) === 1,
				createdAt: row.created_at as string,
			}));
	}

	disableInviteCodes(codes?: string[], accounts?: string[]): void {
		if (codes && codes.length > 0) {
			for (const code of codes) {
				this.sql.exec(
					"UPDATE invite_codes SET disabled = 1 WHERE code = ?",
					code,
				);
			}
		}
		if (accounts && accounts.length > 0) {
			for (const account of accounts) {
				this.sql.exec(
					"UPDATE invite_codes SET disabled = 1 WHERE for_account = ?",
					account,
				);
			}
		}
	}

	// ============================================
	// Passkey Methods
	// ============================================

	/**
	 * Save a passkey credential.
	 */
	savePasskey(
		credentialId: string,
		publicKey: Uint8Array,
		counter: number,
		name?: string,
	): void {
		this.sql.exec(
			`INSERT INTO passkeys (credential_id, public_key, counter, name)
			 VALUES (?, ?, ?, ?)`,
			credentialId,
			publicKey,
			counter,
			name ?? null,
		);
	}

	/**
	 * Get a passkey by credential ID.
	 */
	getPasskey(credentialId: string): {
		credentialId: string;
		publicKey: Uint8Array;
		counter: number;
		name: string | null;
		createdAt: string;
		lastUsedAt: string | null;
	} | null {
		const rows = this.sql
			.exec(
				`SELECT credential_id, public_key, counter, name, created_at, last_used_at
				 FROM passkeys WHERE credential_id = ?`,
				credentialId,
			)
			.toArray();

		if (rows.length === 0) return null;

		const row = rows[0]!;
		return {
			credentialId: row.credential_id as string,
			publicKey: new Uint8Array(row.public_key as ArrayBuffer),
			counter: row.counter as number,
			name: row.name as string | null,
			createdAt: row.created_at as string,
			lastUsedAt: row.last_used_at as string | null,
		};
	}

	/**
	 * List all passkeys.
	 */
	listPasskeys(): Array<{
		credentialId: string;
		name: string | null;
		createdAt: string;
		lastUsedAt: string | null;
	}> {
		const rows = this.sql
			.exec(
				`SELECT credential_id, name, created_at, last_used_at
				 FROM passkeys ORDER BY created_at DESC`,
			)
			.toArray();

		return rows.map((row) => ({
			credentialId: row.credential_id as string,
			name: row.name as string | null,
			createdAt: row.created_at as string,
			lastUsedAt: row.last_used_at as string | null,
		}));
	}

	/**
	 * Delete a passkey.
	 */
	deletePasskey(credentialId: string): boolean {
		const before = this.sql.exec("SELECT COUNT(*) as c FROM passkeys").one();
		this.sql.exec("DELETE FROM passkeys WHERE credential_id = ?", credentialId);
		const after = this.sql.exec("SELECT COUNT(*) as c FROM passkeys").one();
		return (before.c as number) > (after.c as number);
	}

	/**
	 * Update passkey counter after successful authentication.
	 */
	updatePasskeyCounter(credentialId: string, counter: number): void {
		this.sql.exec(
			`UPDATE passkeys SET counter = ?, last_used_at = datetime('now')
			 WHERE credential_id = ?`,
			counter,
			credentialId,
		);
	}

	/**
	 * Check if any passkeys exist (for conditional UI).
	 */
	hasPasskeys(): boolean {
		const result = this.sql.exec("SELECT COUNT(*) as c FROM passkeys").one();
		return (result.c as number) > 0;
	}

	// ============================================
	// Passkey Registration Token Methods
	// ============================================

	/**
	 * Save a registration token with challenge and optional name.
	 */
	savePasskeyToken(
		token: string,
		challenge: string,
		expiresAt: number,
		name?: string,
	): void {
		this.sql.exec(
			`INSERT INTO passkey_tokens (token, challenge, expires_at, name) VALUES (?, ?, ?, ?)`,
			token,
			challenge,
			expiresAt,
			name ?? null,
		);
	}

	/**
	 * Get and consume a registration token.
	 */
	/**
	 * Check whether a live passkey registration token belongs to this account.
	 */
	hasPasskeyToken(token: string): boolean {
		const rows = this.sql
			.exec(
				"SELECT 1 FROM passkey_tokens WHERE token = ? AND expires_at > ? LIMIT 1",
				token,
				Date.now(),
			)
			.toArray();
		return rows.length > 0;
	}

	peekPasskeyToken(
		token: string,
	): { challenge: string; name: string | null } | null {
		const rows = this.sql
			.exec(
				`SELECT challenge, expires_at, name FROM passkey_tokens WHERE token = ?`,
				token,
			)
			.toArray();
		if (rows.length === 0) return null;
		const row = rows[0]!;
		const expiresAt = row.expires_at as number;
		if (Date.now() > expiresAt) return null;
		return {
			challenge: row.challenge as string,
			name: (row.name as string) ?? null,
		};
	}

	consumePasskeyToken(
		token: string,
	): { challenge: string; name: string | null } | null {
		const rows = this.sql
			.exec(
				`SELECT challenge, expires_at, name FROM passkey_tokens WHERE token = ?`,
				token,
			)
			.toArray();

		if (rows.length === 0) return null;

		const row = rows[0]!;
		const expiresAt = row.expires_at as number;

		// Delete the token (single-use)
		this.sql.exec("DELETE FROM passkey_tokens WHERE token = ?", token);

		// Check if expired
		if (Date.now() > expiresAt) return null;

		return {
			challenge: row.challenge as string,
			name: (row.name as string) ?? null,
		};
	}

	/**
	 * Clean up expired tokens.
	 */
	cleanupPasskeyTokens(): void {
		this.sql.exec(
			"DELETE FROM passkey_tokens WHERE expires_at < ?",
			Date.now(),
		);
	}

	// ============================================
	// App Password Methods
	// ============================================

	/**
	 * Save an app password (store bcrypt hash, not plaintext).
	 */
	saveAppPassword(
		name: string,
		passwordHash: string,
		scope?: string | null,
	): void {
		this.sql.exec(
			`INSERT INTO app_passwords (name, password_hash, scope) VALUES (?, ?, ?)`,
			name,
			passwordHash,
			scope ?? null,
		);
	}

	/**
	 * List all app passwords (names, dates, scope — never return hashes).
	 * A null scope is a legacy full-trust app password.
	 */
	listAppPasswords(): Array<{
		name: string;
		createdAt: string;
		scope: string | null;
	}> {
		const rows = this.sql
			.exec(
				`SELECT name, created_at, scope FROM app_passwords ORDER BY created_at DESC`,
			)
			.toArray();

		return rows.map((row) => ({
			name: row.name as string,
			createdAt: sqliteDatetimeToIso(row.created_at as string),
			scope: (row.scope as string) ?? null,
		}));
	}

	/** Granular scope of one app password; null = full trust / unknown. */
	getAppPasswordScope(name: string): string | null {
		const row = this.sql
			.exec(`SELECT scope FROM app_passwords WHERE name = ?`, name)
			.toArray()[0];
		return (row?.scope as string) ?? null;
	}

	/**
	 * Delete an app password by name.
	 */
	deleteAppPassword(name: string): boolean {
		const before = this.sql
			.exec("SELECT COUNT(*) as c FROM app_passwords")
			.one();
		this.sql.exec("DELETE FROM app_passwords WHERE name = ?", name);
		const after = this.sql
			.exec("SELECT COUNT(*) as c FROM app_passwords")
			.one();
		return (before.c as number) > (after.c as number);
	}

	/**
	 * Get all app password hashes for verification during login.
	 */
	getAppPasswordHashes(): Array<{
		name: string;
		passwordHash: string;
		scope: string | null;
	}> {
		const rows = this.sql
			.exec(`SELECT name, password_hash, scope FROM app_passwords`)
			.toArray();

		return rows.map((row) => ({
			name: row.name as string,
			passwordHash: row.password_hash as string,
			scope: (row.scope as string) ?? null,
		}));
	}

	// ============================================
	// TOTP two-factor Methods
	// ============================================

	getTotpState(): {
		enabled: boolean;
		secretEncrypted: string | null;
		pendingSecretEncrypted: string | null;
		pendingExpiresAt: number | null;
		lastUsedStep: number;
		lockedUntil: number;
	} {
		const row = this.sql
			.exec(`SELECT * FROM totp_state WHERE id = 1`)
			.toArray()[0];
		return {
			enabled: row?.enabled === 1,
			secretEncrypted: (row?.secret_encrypted as string) ?? null,
			pendingSecretEncrypted: (row?.pending_secret_encrypted as string) ?? null,
			pendingExpiresAt: (row?.pending_expires_at as number) ?? null,
			lastUsedStep: (row?.last_used_step as number) ?? 0,
			lockedUntil: (row?.locked_until as number) ?? 0,
		};
	}

	/** Store a pending enrollment secret (sealed), valid for 10 minutes. */
	setPendingTotp(secretEncrypted: string): void {
		this.sql.exec(
			`UPDATE totp_state SET pending_secret_encrypted = ?,
			 pending_expires_at = ? WHERE id = 1`,
			secretEncrypted,
			Date.now() + 10 * 60_000,
		);
	}

	/**
	 * Activate the pending secret after a valid proof code. The proof
	 * step becomes the replay floor so the enrollment code itself cannot
	 * be replayed as a login factor.
	 */
	enableTotp(proofStep: number, backupCodeHashes: string[]): void {
		this.sql.exec(
			`UPDATE totp_state SET secret_encrypted = pending_secret_encrypted,
			 pending_secret_encrypted = NULL, pending_expires_at = NULL,
			 enabled = 1, last_used_step = ?, failed_attempts = 0,
			 locked_until = 0, enabled_at = ? WHERE id = 1`,
			proofStep,
			Date.now(),
		);
		this.sql.exec(`DELETE FROM totp_backup_codes`);
		for (const hash of backupCodeHashes) {
			this.sql.exec(
				`INSERT OR IGNORE INTO totp_backup_codes (code_hash) VALUES (?)`,
				hash,
			);
		}
	}

	/** Disable TOTP entirely (user disable or operator reset). */
	clearTotp(): void {
		this.sql.exec(
			`UPDATE totp_state SET secret_encrypted = NULL,
			 pending_secret_encrypted = NULL, pending_expires_at = NULL,
			 enabled = 0, last_used_step = 0, failed_attempts = 0,
			 locked_until = 0, enabled_at = NULL WHERE id = 1`,
		);
		this.sql.exec(`DELETE FROM totp_backup_codes`);
	}

	/**
	 * Atomically accept a TOTP step: succeeds only when it is newer than
	 * every previously accepted step, so a captured code cannot be
	 * replayed inside its validity window.
	 */
	consumeTotpStep(step: number): boolean {
		const result = this.sql.exec(
			`UPDATE totp_state SET last_used_step = ?, failed_attempts = 0
			 WHERE id = 1 AND enabled = 1 AND last_used_step < ?`,
			step,
			step,
		);
		return result.rowsWritten === 1;
	}

	/** Atomically consume a one-time backup code by hash. */
	consumeBackupCode(codeHash: string): boolean {
		const result = this.sql.exec(
			`UPDATE totp_backup_codes SET used_at = ?
			 WHERE code_hash = ? AND used_at IS NULL`,
			Date.now(),
			codeHash,
		);
		if (result.rowsWritten === 1) {
			this.sql.exec(`UPDATE totp_state SET failed_attempts = 0 WHERE id = 1`);
			return true;
		}
		return false;
	}

	countBackupCodes(): number {
		const row = this.sql
			.exec(`SELECT COUNT(*) as c FROM totp_backup_codes WHERE used_at IS NULL`)
			.one();
		return row.c as number;
	}

	/**
	 * Record a failed factor attempt; 5 consecutive failures lock factor
	 * verification for 5 minutes (on top of the IP rate limiter).
	 * Returns the lock expiry (ms epoch), 0 when not locked.
	 */
	recordTotpFailure(): number {
		const row = this.sql
			.exec(`SELECT failed_attempts FROM totp_state WHERE id = 1`)
			.toArray()[0];
		const attempts = ((row?.failed_attempts as number) ?? 0) + 1;
		const lockedUntil = attempts >= 5 ? Date.now() + 5 * 60_000 : 0;
		this.sql.exec(
			`UPDATE totp_state SET failed_attempts = ?, locked_until = ?
			 WHERE id = 1`,
			lockedUntil ? 0 : attempts,
			lockedUntil,
		);
		return lockedUntil;
	}

	// ============================================
	// Session Methods
	// ============================================

	/** Record freshly issued session tokens (one row per jti). */
	recordSessionTokens(
		tokens: Array<{
			jti: string;
			sid: string;
			kind: "access" | "refresh";
			expiresAt: number;
		}>,
		appPasswordName?: string,
	): void {
		const now = Date.now();
		for (const token of tokens) {
			this.sql.exec(
				`INSERT OR REPLACE INTO sessions
				 (jti, sid, kind, app_password_name, expires_at, revoked, created_at)
				 VALUES (?, ?, ?, ?, ?, 0, ?)`,
				token.jti,
				token.sid,
				token.kind,
				appPasswordName ?? null,
				token.expiresAt,
				now,
			);
		}
	}

	/** True when this exact token is recorded, unrevoked and unexpired. */
	isSessionTokenLive(
		jti: string,
		sid: string,
		kind: "access" | "refresh",
	): boolean {
		const row = this.sql
			.exec(
				`SELECT 1 FROM sessions
				 WHERE jti = ? AND sid = ? AND kind = ? AND revoked = 0
				   AND expires_at > ? LIMIT 1`,
				jti,
				sid,
				kind,
				Date.now(),
			)
			.toArray()[0];
		return row !== undefined;
	}

	/**
	 * Atomically consume a refresh token for rotation: succeeds exactly
	 * once per jti. A second presentation (replay / concurrent refresh)
	 * fails, and the caller revokes the whole session family.
	 */
	consumeRefreshToken(jti: string, sid: string): boolean {
		const result = this.sql.exec(
			`UPDATE sessions SET revoked = 1
			 WHERE jti = ? AND sid = ? AND kind = 'refresh' AND revoked = 0
			   AND expires_at > ?`,
			jti,
			sid,
			Date.now(),
		);
		return result.rowsWritten === 1;
	}

	/** App-password name a session family was created with, if any. */
	getSessionAppPasswordName(sid: string): string | null {
		const row = this.sql
			.exec(
				`SELECT app_password_name FROM sessions
				 WHERE sid = ? AND app_password_name IS NOT NULL LIMIT 1`,
				sid,
			)
			.toArray()[0];
		return (row?.app_password_name as string) ?? null;
	}

	/** Revoke every token of one login (logout / refresh replay). */
	revokeSessionFamily(sid: string): void {
		this.sql.exec("UPDATE sessions SET revoked = 1 WHERE sid = ?", sid);
	}

	/** Revoke every session created with the named app password. */
	revokeAppPasswordSessions(name: string): void {
		this.sql.exec(
			"UPDATE sessions SET revoked = 1 WHERE app_password_name = ?",
			name,
		);
	}

	/** Revoke all sessions (password reset / takedown). */
	revokeAllSessions(): void {
		this.sql.exec("UPDATE sessions SET revoked = 1");
	}

	/** Drop expired session rows. */
	cleanupSessions(): void {
		this.sql.exec("DELETE FROM sessions WHERE expires_at < ?", Date.now());
	}
}
