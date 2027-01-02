import { DurableObject } from "cloudflare:workers";
import type { PDSEnv } from "./types";
import { Sequencer } from "./repo/sequencer";
import { Firehose } from "./repo/firehose";
import { SqliteOAuthStorage } from "./oauth-storage";
import type { ClientMetadata, PARData } from "@gethaven/oauth-provider";

export interface TenantConfig {
	did: string;
	handle: string;
	signingKey: string;
	signingKeyPublic: string;
	jwtSecret: string;
	passwordHash: string;
	authToken: string;
	enabled: boolean;
}

export interface TenantRecord {
	did: string;
	handle: string;
	sealedConfig: string;
}

/** What an indexed token is, for routing and later pruning. */
export type TenantTokenKind =
	| "oauth-access"
	| "oauth-refresh"
	| "oauth-code"
	| "passkey"
	| "auth-token"
	| "email-token";

export interface TenantTokenIndexEntry {
	tokenHash: string;
	did: string;
	kind: TenantTokenKind;
}

export class TenantDirectoryDurableObject extends DurableObject<PDSEnv> {
	private sequencer: Sequencer | null = null;
	private firehose: Firehose | null = null;
	private oauthShared: SqliteOAuthStorage | null = null;
	/** Serializes firehose ingest so broadcast order matches global seq. */
	private ingestQueue: Promise<unknown> = Promise.resolve();

	constructor(ctx: DurableObjectState, env: PDSEnv) {
		super(ctx, env);
	}

	private ensureFirehose(): { sequencer: Sequencer; firehose: Firehose } {
		if (!this.sequencer || !this.firehose) {
			this.sequencer = new Sequencer(this.ctx.storage.sql, (fn) =>
				this.ctx.storage.transactionSync(fn),
			);
			this.sequencer.initSchema();
			this.firehose = new Firehose(this.sequencer, () =>
				this.ctx.getWebSockets(),
			);
		}
		return { sequencer: this.sequencer, firehose: this.firehose };
	}

	/**
	 * Shared pre-auth OAuth state (client metadata cache, PAR requests,
	 * DPoP nonces). These exist before any tenant is known — a PAR
	 * request arrives before login — so they cannot live in a tenant
	 * account DO. Client metadata is public, PAR params are bound to
	 * the client and consumed once, and nonces are global replay
	 * protection; none of it is tenant-secret.
	 */
	private ensureOAuthShared(): SqliteOAuthStorage {
		if (!this.oauthShared) {
			this.oauthShared = new SqliteOAuthStorage(this.ctx.storage.sql);
			this.oauthShared.initSchema();
		}
		return this.oauthShared;
	}

	async oauthSaveClient(
		clientId: string,
		metadata: ClientMetadata,
	): Promise<void> {
		await this.ensureOAuthShared().saveClient(clientId, metadata);
	}
	async oauthGetClient(clientId: string): Promise<ClientMetadata | null> {
		return this.ensureOAuthShared().getClient(clientId);
	}
	async oauthSavePAR(requestUri: string, data: PARData): Promise<void> {
		await this.ensureOAuthShared().savePAR(requestUri, data);
	}
	async oauthGetPAR(requestUri: string): Promise<PARData | null> {
		return this.ensureOAuthShared().getPAR(requestUri);
	}
	async oauthDeletePAR(requestUri: string): Promise<void> {
		await this.ensureOAuthShared().deletePAR(requestUri);
	}
	async oauthCheckAndSaveNonce(nonce: string): Promise<boolean> {
		return this.ensureOAuthShared().checkAndSaveNonce(nonce);
	}
	async oauthConsumePAR(
		requestUri: string,
		clientId: string,
	): Promise<PARData | null> {
		return this.ensureOAuthShared().consumePAR(requestUri, clientId);
	}

	/**
	 * Ingest one event from a tenant account DO. Assigns the global seq,
	 * persists it for backfill, and broadcasts to connected relays.
	 * Idempotent on (did, localSeq).
	 */
	async ingestFirehoseEvent(
		did: string,
		localSeq: number,
		type: string,
		payload: Uint8Array,
	): Promise<{ seq: number; duplicate: boolean }> {
		// Serialize ingest: seq assignment and broadcast must not
		// interleave across concurrent account forwards, or relays see
		// events out of order.
		const run = this.ingestQueue.then(
			() => this.ingestFirehoseEventLocked(did, localSeq, type, payload),
			() => this.ingestFirehoseEventLocked(did, localSeq, type, payload),
		);
		this.ingestQueue = run.then(
			() => undefined,
			() => undefined,
		);
		return run;
	}

	private async ingestFirehoseEventLocked(
		did: string,
		localSeq: number,
		type: string,
		payload: Uint8Array,
	): Promise<{ seq: number; duplicate: boolean }> {
		this.initSchema();
		// Reject events for accounts the directory does not know
		// (deleted, or never existed): an in-flight write racing a
		// deletion must not resurrect the repo on the firehose after
		// the #account(deleted) event. The one exception is that
		// terminal event itself, sequenced while the record exists.
		const known = this.ctx.storage.sql
			.exec("SELECT 1 FROM tenant_accounts WHERE did = ? LIMIT 1", did)
			.toArray()[0];
		if (!known) return { seq: 0, duplicate: true };
		const { sequencer, firehose } = this.ensureFirehose();
		const result = sequencer.sequenceExternal(did, localSeq, type, payload);
		await this.ensureAlarm();
		if (!result.duplicate) {
			const events = await sequencer.getEventsSince(result.seq - 1, 1);
			const event = events[0];
			if (event && event.seq === result.seq) {
				await firehose.broadcast(event);
			}
		}
		return result;
	}

	/**
	 * Pull any events account DOs sequenced locally but never forwarded
	 * (e.g. from before aggregation existed, or after a forward failure).
	 * Safe to call repeatedly; dedupe makes it a no-op when caught up.
	 */
	async syncFirehoseFromAccounts(): Promise<number> {
		const { sequencer } = this.ensureFirehose();
		const accounts = await this.listAccounts();
		let ingested = 0;
		for (const account of accounts) {
			const stub = this.env.ACCOUNT.get(
				this.env.ACCOUNT.idFromName(account.did),
			);
			let cursor = sequencer.maxForwardedLocalSeq(account.did);
			for (;;) {
				let batch;
				try {
					batch = await stub.exportFirehoseEvents(cursor, 200);
				} catch {
					break;
				}
				if (batch.length === 0) break;
				for (const item of batch) {
					const result = await this.ingestFirehoseEvent(
						account.did,
						item.seq,
						item.type,
						item.payload,
					);
					if (!result.duplicate) ingested++;
					cursor = item.seq;
				}
				if (batch.length < 200) break;
			}
		}
		return ingested;
	}

	async closeFirehoseSockets(): Promise<number> {
		const sockets = this.ctx.getWebSockets();
		for (const ws of sockets) {
			try {
				ws.close(1012, "service restart");
			} catch {}
		}
		return sockets.length;
	}

	override async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname !== "/xrpc/com.atproto.sync.subscribeRepos") {
			return new Response("Method not allowed", { status: 405 });
		}
		if (request.headers.get("Upgrade") !== "websocket") {
			return Response.json(
				{ error: "InvalidRequest", message: "Expected WebSocket upgrade" },
				{ status: 400 },
			);
		}
		const cursorParam = url.searchParams.get("cursor");
		let cursor: number | null = null;
		if (cursorParam !== null) {
			if (!/^\d+$/.test(cursorParam)) {
				return Response.json(
					{ error: "InvalidRequest", message: "Invalid cursor" },
					{ status: 400 },
				);
			}
			cursor = Number(cursorParam);
		}
		await this.syncFirehoseFromAccounts();
		const { firehose } = this.ensureFirehose();
		const pair = new WebSocketPair();
		const client = pair[0];
		const server = pair[1];
		this.ctx.acceptWebSocket(server);
		server.serializeAttachment({
			cursor: cursor ?? 0,
			connectedAt: Date.now(),
			ip: request.headers.get("CF-Connecting-IP") ?? null,
		});
		if (cursor !== null) {
			await firehose.backfill(server, cursor);
		}
		return new Response(null, { status: 101, webSocket: client });
	}

	override webSocketMessage(): void {}
	override webSocketClose(): void {}
	override webSocketError(_ws: WebSocket, error: Error): void {
		console.error("Firehose WebSocket error:", error);
	}

	private initSchema(): void {
		this.ctx.storage.sql.exec(`
			CREATE TABLE IF NOT EXISTS tenant_accounts (
				did TEXT PRIMARY KEY,
				handle TEXT NOT NULL UNIQUE,
				config TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				created_at TEXT NOT NULL DEFAULT (datetime('now'))
			);
			CREATE TABLE IF NOT EXISTS tenant_token_index (
				token_hash TEXT PRIMARY KEY,
				did TEXT NOT NULL,
				kind TEXT NOT NULL
			);
			CREATE INDEX IF NOT EXISTS idx_token_index_did
				ON tenant_token_index(did);
			CREATE TABLE IF NOT EXISTS tenant_tombstones (
				did TEXT PRIMARY KEY,
				deleted_at INTEGER NOT NULL
			);
			CREATE TABLE IF NOT EXISTS web_sessions (
				token_hash TEXT PRIMARY KEY,
				did TEXT NOT NULL,
				handle TEXT NOT NULL,
				expires_at INTEGER NOT NULL,
				created_at INTEGER NOT NULL
			);
			CREATE INDEX IF NOT EXISTS idx_web_sessions_did
				ON web_sessions(did);
			CREATE TABLE IF NOT EXISTS tenant_invites (
				token_hash TEXT PRIMARY KEY,
				did TEXT UNIQUE,
				expires_at INTEGER NOT NULL,
				used_at INTEGER,
				permanent INTEGER NOT NULL DEFAULT 0
			);
		`);
		// Migrations: login-by-email index, token-index ageing, permanent invites.
		for (const ddl of [
			"ALTER TABLE tenant_accounts ADD COLUMN email TEXT",
			"ALTER TABLE tenant_token_index ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE tenant_invites ADD COLUMN permanent INTEGER NOT NULL DEFAULT 0",
		]) {
			try {
				this.ctx.storage.sql.exec(ddl);
			} catch {
				// Column already exists.
			}
		}
		this.ctx.storage.sql.exec(
			"CREATE INDEX IF NOT EXISTS idx_tenant_accounts_email ON tenant_accounts(email)",
		);
	}

	async createInvite(
		tokenHash: string,
		expiresAt: number,
		did?: string,
		permanent = false,
	): Promise<void> {
		this.initSchema();
		this.ctx.storage.sql.exec(
			"INSERT INTO tenant_invites (token_hash, did, expires_at, permanent) VALUES (?, ?, ?, ?)",
			tokenHash,
			did ?? null,
			expiresAt,
			permanent ? 1 : 0,
		);
	}

	async getInvite(tokenHash: string): Promise<{
		did: string | null;
		expiresAt: number;
		used: boolean;
		permanent: boolean;
	} | null> {
		this.initSchema();
		const row = this.ctx.storage.sql
			.exec(
				"SELECT did, expires_at, used_at, permanent FROM tenant_invites WHERE token_hash = ?",
				tokenHash,
			)
			.toArray()[0];
		if (!row) return null;
		const permanent = (row.permanent as number) !== 0;
		return {
			did: (row.did as string | null) ?? null,
			expiresAt: row.expires_at as number,
			// Permanent invites are multi-use and never expire, so they
			// never read as used or expired to callers.
			used: !permanent && row.used_at !== null,
			permanent,
		};
	}

	// ---------------------------------------------------------------
	// Browser sign-in sessions (OAuth authorize + account portal).
	// Opaque cookie tokens, hashed at rest, 7-day expiry, revocable
	// per session or per account. Expired rows are pruned on write.
	// ---------------------------------------------------------------

	async createWebSession(
		tokenHash: string,
		did: string,
		handle: string,
		expiresAt: number,
	): Promise<void> {
		this.initSchema();
		const now = Date.now();
		this.ctx.storage.sql.exec(
			"DELETE FROM web_sessions WHERE expires_at <= ?",
			now,
		);
		this.ctx.storage.sql.exec(
			"INSERT OR REPLACE INTO web_sessions (token_hash, did, handle, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
			tokenHash,
			did,
			handle,
			expiresAt,
			now,
		);
	}

	async getWebSession(
		tokenHash: string,
	): Promise<{ did: string; handle: string; expiresAt: number } | null> {
		this.initSchema();
		const row = this.ctx.storage.sql
			.exec(
				"SELECT did, handle, expires_at FROM web_sessions WHERE token_hash = ? AND expires_at > ?",
				tokenHash,
				Date.now(),
			)
			.toArray()[0];
		if (!row) return null;
		return {
			did: row.did as string,
			handle: row.handle as string,
			expiresAt: row.expires_at as number,
		};
	}

	async deleteWebSession(tokenHash: string): Promise<void> {
		this.initSchema();
		this.ctx.storage.sql.exec(
			"DELETE FROM web_sessions WHERE token_hash = ?",
			tokenHash,
		);
	}

	async deleteWebSessionsForAccount(did: string): Promise<void> {
		this.initSchema();
		this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE did = ?", did);
	}

	async consumeInvite(tokenHash: string, did: string): Promise<boolean> {
		this.initSchema();
		const result = this.ctx.storage.sql.exec(
			`UPDATE tenant_invites
			 SET used_at = CASE WHEN permanent = 1 THEN used_at ELSE ? END
			 WHERE token_hash = ?
			   AND (permanent = 1 OR (used_at IS NULL AND expires_at > ?))
			   AND (did IS NULL OR did = ?)`,
			Date.now(),
			tokenHash,
			Date.now(),
			did,
		);
		return result.rowsWritten === 1;
	}

	async putAccount(
		did: string,
		handle: string,
		sealedConfig: string,
		enabled?: boolean,
		email?: string | null,
	): Promise<void> {
		this.initSchema();
		this.ctx.storage.sql.exec(
			`INSERT INTO tenant_accounts (did, handle, config, enabled, email)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(did) DO UPDATE SET
			   handle = excluded.handle, config = excluded.config,
			   enabled = COALESCE(?, tenant_accounts.enabled),
			   email = COALESCE(excluded.email, tenant_accounts.email)`,
			did,
			handle.toLowerCase(),
			sealedConfig,
			enabled === false ? 0 : 1,
			email?.toLowerCase() ?? null,
			enabled === undefined ? null : enabled ? 1 : 0,
		);
		this.ctx.storage.sql.exec(
			"DELETE FROM tenant_tombstones WHERE did = ?",
			did,
		);
	}

	/**
	 * Consume an invite and create the account in one transaction, so
	 * concurrent creations cannot both spend one invite or leave a
	 * consumed invite without an account. Handle uniqueness is also
	 * arbitrated here. Returns "created" | "invite-invalid" |
	 * "handle-taken".
	 */
	async consumeInviteAndPutAccount(
		tokenHash: string,
		did: string,
		handle: string,
		sealedConfig: string,
		email?: string | null,
		enabled = true,
	): Promise<"created" | "invite-invalid" | "handle-taken"> {
		this.initSchema();
		return this.ctx.storage.transactionSync(() => {
			const sql = this.ctx.storage.sql;
			const owner = sql
				.exec(
					"SELECT did FROM tenant_accounts WHERE handle = ?",
					handle.toLowerCase(),
				)
				.toArray()[0];
			if (owner && owner.did !== did) return "handle-taken";
			const consumed = sql.exec(
				`UPDATE tenant_invites
				 SET used_at = CASE WHEN permanent = 1 THEN used_at ELSE ? END
				 WHERE token_hash = ?
				   AND (permanent = 1 OR (used_at IS NULL AND expires_at > ?))
				   AND (did IS NULL OR did = ?)`,
				Date.now(),
				tokenHash,
				Date.now(),
				did,
			);
			if (consumed.rowsWritten !== 1) return "invite-invalid";
			sql.exec(
				`INSERT INTO tenant_accounts (did, handle, config, enabled, email)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(did) DO UPDATE SET
				   handle = excluded.handle, config = excluded.config,
				   enabled = excluded.enabled,
				   email = COALESCE(excluded.email, tenant_accounts.email)`,
				did,
				handle.toLowerCase(),
				sealedConfig,
				enabled ? 1 : 0,
				email?.toLowerCase() ?? null,
			);
			sql.exec("DELETE FROM tenant_tombstones WHERE did = ?", did);
			return "created";
		});
	}

	/**
	 * Consume an official-protocol invite code and create the account in one
	 * transaction, so a PLC submission failure never burns a single-use code.
	 */
	async consumeInviteCodeAndPutAccount(
		code: string,
		did: string,
		handle: string,
		sealedConfig: string,
		email?: string | null,
		enabled = true,
	): Promise<"created" | "invite-invalid" | "handle-taken"> {
		this.initSchema();
		this.ensureParityTables();
		return this.ctx.storage.transactionSync(() => {
			const sql = this.ctx.storage.sql;
			const owner = sql
				.exec(
					"SELECT did FROM tenant_accounts WHERE handle = ?",
					handle.toLowerCase(),
				)
				.toArray()[0];
			if (owner && owner.did !== did) return "handle-taken";
			const invite = sql
				.exec(
					"SELECT use_count, uses, disabled FROM tenant_invite_codes WHERE code = ?",
					code,
				)
				.toArray()[0];
			if (
				!invite ||
				(invite.disabled as number) !== 0 ||
				(invite.uses as number) >= (invite.use_count as number)
			) {
				return "invite-invalid";
			}
			sql.exec(
				"UPDATE tenant_invite_codes SET uses = uses + 1 WHERE code = ?",
				code,
			);
			sql.exec(
				`INSERT INTO tenant_accounts (did, handle, config, enabled, email)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(did) DO UPDATE SET
					handle = excluded.handle,
					config = excluded.config,
					enabled = excluded.enabled,
					email = COALESCE(excluded.email, tenant_accounts.email)`,
				did,
				handle.toLowerCase(),
				sealedConfig,
				enabled ? 1 : 0,
				email?.toLowerCase() ?? null,
			);
			sql.exec("DELETE FROM tenant_tombstones WHERE did = ?", did);
			return "created";
		});
	}

	/** Replace only the sealed config (password reset, key rotation). */
	async putAccountConfig(did: string, sealedConfig: string): Promise<void> {
		this.initSchema();
		this.ctx.storage.sql.exec(
			"UPDATE tenant_accounts SET config = ? WHERE did = ?",
			sealedConfig,
			did,
		);
	}

	async setAccountEmail(did: string, email: string | null): Promise<void> {
		this.initSchema();
		this.ctx.storage.sql.exec(
			"UPDATE tenant_accounts SET email = ? WHERE did = ?",
			email?.toLowerCase() ?? null,
			did,
		);
	}

	async getAccountByEmail(email: string): Promise<TenantRecord | null> {
		this.initSchema();
		const row = this.ctx.storage.sql
			.exec(
				`SELECT did, handle, config FROM tenant_accounts
				 WHERE enabled = 1 AND email = ? LIMIT 1`,
				email.toLowerCase(),
			)
			.toArray()[0];
		if (!row) return null;
		return {
			did: row.did as string,
			handle: row.handle as string,
			sealedConfig: row.config as string,
		};
	}

	/** Atomically move an account to a new handle; false if taken. */
	async updateAccountHandle(did: string, handle: string): Promise<boolean> {
		this.initSchema();
		return this.ctx.storage.transactionSync(() => {
			const sql = this.ctx.storage.sql;
			const owner = sql
				.exec(
					"SELECT did FROM tenant_accounts WHERE handle = ?",
					handle.toLowerCase(),
				)
				.toArray()[0];
			if (owner && owner.did !== did) return false;
			const result = sql.exec(
				"UPDATE tenant_accounts SET handle = ? WHERE did = ?",
				handle.toLowerCase(),
				did,
			);
			return result.rowsWritten > 0;
		});
	}

	async isAccountEnabled(did: string): Promise<boolean> {
		this.initSchema();
		const row = this.ctx.storage.sql
			.exec("SELECT enabled FROM tenant_accounts WHERE did = ?", did)
			.toArray()[0];
		return row ? (row.enabled as number) === 1 : false;
	}

	async getAccount(identifier: string): Promise<TenantRecord | null> {
		return this.readAccount(identifier, true);
	}

	async getAccountAny(identifier: string): Promise<TenantRecord | null> {
		return this.readAccount(identifier, false);
	}

	async getAccountProfile(identifier: string): Promise<{
		did: string;
		handle: string;
		email: string | null;
		enabled: boolean;
	} | null> {
		this.initSchema();
		const normalized = identifier.toLowerCase();
		const row = this.ctx.storage.sql
			.exec(
				`SELECT did, handle, email, enabled FROM tenant_accounts
				 WHERE did = ? OR handle = ? OR email = ? LIMIT 1`,
				identifier,
				normalized,
				normalized,
			)
			.toArray()[0];
		if (!row) return null;
		return {
			did: row.did as string,
			handle: row.handle as string,
			email: (row.email as string | null) ?? null,
			enabled: (row.enabled as number) === 1,
		};
	}

	async searchAccounts(
		query: string,
		limit: number,
		cursor?: string,
	): Promise<{
		accounts: Array<{
			did: string;
			handle: string;
			email: string | null;
			enabled: boolean;
		}>;
		nextCursor?: string;
	}> {
		this.initSchema();
		const q = query.toLowerCase();
		const rows = this.ctx.storage.sql
			.exec(
				`SELECT did, handle, email, enabled FROM tenant_accounts
				 WHERE (? = '' OR instr(lower(did), ?) > 0
				   OR instr(lower(handle), ?) > 0 OR instr(lower(coalesce(email, '')), ?) > 0)
				   AND (? IS NULL OR did > ?)
				 ORDER BY did ASC LIMIT ?`,
				q,
				q,
				q,
				q,
				cursor ?? null,
				cursor ?? "",
				limit + 1,
			)
			.toArray();
		const hasMore = rows.length > limit;
		const page = rows.slice(0, limit).map((row) => ({
			did: row.did as string,
			handle: row.handle as string,
			email: (row.email as string | null) ?? null,
			enabled: (row.enabled as number) === 1,
		}));
		return {
			accounts: page,
			...(hasMore && page.length > 0
				? { nextCursor: page[page.length - 1]!.did }
				: {}),
		};
	}

	private readAccount(
		identifier: string,
		enabledOnly: boolean,
	): TenantRecord | null {
		this.initSchema();
		const normalized = identifier.toLowerCase();
		const row = this.ctx.storage.sql
			.exec(
				`SELECT did, handle, config FROM tenant_accounts
				 WHERE ${enabledOnly ? "enabled = 1 AND " : ""}(did = ? OR handle = ? OR email = ?)`,
				identifier,
				normalized,
				normalized,
			)
			.toArray()[0];
		if (!row) return null;
		return {
			did: row.did as string,
			handle: row.handle as string,
			sealedConfig: row.config as string,
		};
	}

	async setAccountEnabled(did: string, enabled: boolean): Promise<void> {
		this.initSchema();
		this.ctx.storage.sql.exec(
			"UPDATE tenant_accounts SET enabled = ? WHERE did = ?",
			enabled ? 1 : 0,
			did,
		);
	}

	async deleteAccount(did: string): Promise<void> {
		this.initSchema();
		this.ensureFirehose();
		this.ctx.storage.sql.exec(
			"INSERT OR REPLACE INTO tenant_tombstones (did, deleted_at) VALUES (?, ?)",
			did,
			Date.now(),
		);
		this.ctx.storage.sql.exec("DELETE FROM tenant_accounts WHERE did = ?", did);
		this.ctx.storage.sql.exec(
			"DELETE FROM tenant_token_index WHERE did = ?",
			did,
		);
		this.ctx.storage.sql.exec("DELETE FROM firehose_dedupe WHERE did = ?", did);
	}

	async putTokenIndex(
		tokenHash: string,
		did: string,
		kind: TenantTokenKind,
	): Promise<void> {
		await this.putTokenIndexes([{ tokenHash, did, kind }]);
	}

	/**
	 * Index several tokens atomically (an issued OAuth access/refresh
	 * pair is written in one RPC and one transaction, so routing never
	 * sees half a pair).
	 */
	async putTokenIndexes(entries: TenantTokenIndexEntry[]): Promise<void> {
		this.initSchema();
		this.ctx.storage.transactionSync(() => {
			for (const entry of entries) {
				this.ctx.storage.sql.exec(
					`INSERT INTO tenant_token_index (token_hash, did, kind, created_at)
					 VALUES (?, ?, ?, ?)
					 ON CONFLICT(token_hash) DO UPDATE SET did = excluded.did,
					   kind = excluded.kind, created_at = excluded.created_at`,
					entry.tokenHash,
					entry.did,
					entry.kind,
					Date.now(),
				);
			}
		});
	}

	async lookupTokenIndex(
		tokenHash: string,
	): Promise<{ did: string; kind: string } | null> {
		this.initSchema();
		const row = this.ctx.storage.sql
			.exec(
				"SELECT did, kind FROM tenant_token_index WHERE token_hash = ?",
				tokenHash,
			)
			.toArray()[0];
		if (!row) return null;
		return { did: row.did as string, kind: row.kind as string };
	}

	async deleteTokenIndex(tokenHash: string): Promise<void> {
		await this.deleteTokenIndexes([tokenHash]);
	}

	async deleteTokenIndexes(tokenHashes: string[]): Promise<void> {
		this.initSchema();
		this.ctx.storage.transactionSync(() => {
			for (const tokenHash of tokenHashes) {
				this.ctx.storage.sql.exec(
					"DELETE FROM tenant_token_index WHERE token_hash = ?",
					tokenHash,
				);
			}
		});
	}

	/** Drop token-index rows older than the longest token lifetime. */
	async pruneTokenIndex(olderThanMs: number): Promise<number> {
		this.initSchema();
		const result = this.ctx.storage.sql.exec(
			"DELETE FROM tenant_token_index WHERE created_at > 0 AND created_at < ?",
			Date.now() - olderThanMs,
		);
		return result.rowsWritten;
	}

	/** Prune aggregated firehose log; returns rows deleted. */
	async pruneFirehose(keepCount = 10000): Promise<number> {
		const { sequencer } = this.ensureFirehose();
		return sequencer.pruneAggregated(keepCount);
	}

	override async alarm(): Promise<void> {
		try {
			await this.syncFirehoseFromAccounts();
		} catch (error) {
			console.error("Firehose sync in alarm failed:", error);
		}
		await this.pruneFirehose();
		// Shared pre-auth OAuth state (PAR, auth requests, nonces) and
		// the opaque-token index grow without bound unless swept.
		try {
			this.ensureOAuthShared().cleanup();
		} catch (error) {
			console.error("OAuth shared-state cleanup failed:", error);
		}
		try {
			await this.pruneTokenIndex(100 * 24 * 60 * 60 * 1000);
		} catch (error) {
			console.error("Token index prune failed:", error);
		}
		await this.ctx.storage.setAlarm(Date.now() + 3600000);
	}

	private async ensureAlarm(): Promise<void> {
		if ((await this.ctx.storage.getAlarm()) === null) {
			await this.ctx.storage.setAlarm(Date.now() + 3600000);
		}
	}

	async listAccounts(): Promise<
		Array<{ did: string; handle: string; enabled: boolean }>
	> {
		this.initSchema();
		return this.ctx.storage.sql
			.exec(
				"SELECT did, handle, enabled FROM tenant_accounts ORDER BY created_at",
			)
			.toArray()
			.map((row) => ({
				did: row.did as string,
				handle: row.handle as string,
				enabled: (row.enabled as number) === 1,
			}));
	}

	async listAccountsWithEmail(): Promise<
		Array<{ did: string; handle: string; enabled: boolean; email?: string }>
	> {
		this.initSchema();
		return this.ctx.storage.sql
			.exec(
				"SELECT did, handle, enabled, email FROM tenant_accounts ORDER BY created_at",
			)
			.toArray()
			.map((row) => ({
				did: row.did as string,
				handle: row.handle as string,
				enabled: (row.enabled as number) === 1,
				...(row.email ? { email: row.email as string } : {}),
			}));
	}

	private ensureParityTables(): void {
		this.ctx.storage.sql.exec(`
			CREATE TABLE IF NOT EXISTS tenant_invite_codes (
				code TEXT PRIMARY KEY,
				use_count INTEGER NOT NULL,
				uses INTEGER NOT NULL DEFAULT 0,
				for_account TEXT,
				created_by TEXT NOT NULL,
				created_at TEXT NOT NULL,
				disabled INTEGER NOT NULL DEFAULT 0
			);
		`);
	}

	async createInviteCodeRecord(
		code: string,
		useCount: number,
		forAccount: string | null,
		createdBy: string,
	): Promise<void> {
		this.ensureParityTables();
		this.ctx.storage.sql.exec(
			"INSERT INTO tenant_invite_codes (code, use_count, uses, for_account, created_by, created_at, disabled) VALUES (?, ?, 0, ?, ?, ?, 0)",
			code,
			useCount,
			forAccount,
			createdBy,
			new Date().toISOString(),
		);
	}

	async useInviteCodeRecord(code: string): Promise<boolean> {
		this.ensureParityTables();
		const row = this.ctx.storage.sql
			.exec(
				"SELECT use_count, uses, disabled FROM tenant_invite_codes WHERE code = ?",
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
		this.ctx.storage.sql.exec(
			"UPDATE tenant_invite_codes SET uses = uses + 1 WHERE code = ?",
			code,
		);
		return true;
	}

	async listInviteCodeRecords(): Promise<
		Array<{
			code: string;
			useCount: number;
			uses: number;
			forAccount: string | null;
			disabled: boolean;
			createdAt: string;
		}>
	> {
		this.ensureParityTables();
		return this.ctx.storage.sql
			.exec(
				"SELECT code, use_count, uses, for_account, disabled, created_at FROM tenant_invite_codes ORDER BY created_at DESC",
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

	async disableInviteCodeRecords(
		codes?: string[],
		accounts?: string[],
	): Promise<void> {
		this.ensureParityTables();
		for (const code of codes ?? []) {
			this.ctx.storage.sql.exec(
				"UPDATE tenant_invite_codes SET disabled = 1 WHERE code = ?",
				code,
			);
		}
		for (const account of accounts ?? []) {
			this.ctx.storage.sql.exec(
				"UPDATE tenant_invite_codes SET disabled = 1 WHERE for_account = ?",
				account,
			);
		}
	}

	async listAccountsEmails(): Promise<Record<string, string>> {
		const accounts = await this.listAccountsWithEmail();
		const out: Record<string, string> = {};
		for (const account of accounts) {
			if (account.email) out[account.did] = account.email;
		}
		return out;
	}
}
