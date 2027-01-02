import { DurableObject } from "cloudflare:workers";
import type { Repo } from "@atproto/repo";
import { SqliteRepoStorage } from "./repo/storage";
import { SqliteOAuthStorage } from "./oauth-storage";
import { Sequencer } from "./repo/sequencer";
import { AccountStore } from "./account/store";
import { Firehose } from "./repo/firehose";
import { RepoEngine } from "./repo/engine";
import { RepoFacet } from "./repo/facet";
import { getRepoCar } from "./repo/sync";
import { sweepStagedBlobs } from "./repo/blobs";
import type { PDSEnv } from "./types";
import {
	isLegacySealedData,
	openTenantData,
	sealTenantData,
} from "./tenant-crypto";
import { isDid } from "@atcute/lexicons/syntax";

interface AccountIdentity {
	did: string;
	signingKey: string;
	/** Migration tenants start deactivated until activateAccount. */
	initialActive?: boolean;
}

/**
 * Account Durable Object - manages a single user's AT Protocol repository.
 *
 * This DO provides:
 * - SQLite-backed block storage for the repository
 * - AT Protocol Repo instance for repository operations
 * - Firehose WebSocket connections
 * - Sequence number management
 *
 * The Worker talks to it through three RpcTarget facets — repo(),
 * account() and authStore() — plus the fetch handler for WebSocket
 * upgrades and streaming responses.
 */
export class AccountDurableObject extends DurableObject<PDSEnv> {
	private storage: SqliteRepoStorage | null = null;
	private accountStore: AccountStore | null = null;
	private oauthStorage: SqliteOAuthStorage | null = null;
	private sequencer: Sequencer | null = null;
	private firehose: Firehose | null = null;
	private engine: RepoEngine | null = null;
	private repoFacet: RepoFacet | null = null;
	private storageInitialized = false;
	private accountIdentity: AccountIdentity | null = null;
	/** Set during wipe: blocks re-initialization from racing requests. */
	private wiped = false;
	/** Serializes firehose forwarding so the watermark never rewinds. */
	private forwardQueue: Promise<unknown> = Promise.resolve();

	constructor(ctx: DurableObjectState, env: PDSEnv) {
		super(ctx, env);

		if (env.MULTI_TENANT !== "true") {
			if (!env.SIGNING_KEY) {
				throw new Error("Missing required environment variable: SIGNING_KEY");
			}
			if (!env.DID) {
				throw new Error("Missing required environment variable: DID");
			}
		}
	}

	async configureAccount(identity: AccountIdentity): Promise<void> {
		if (!isDid(identity.did) || !identity.signingKey) {
			throw new Error("A valid DID and signing key are required");
		}
		this.wiped = false;
		if (identity.initialActive === false && this.storageInitialized) {
			// Migration tenant: the repo must stay deactivated until
			// activateAccount, regardless of how storage was first
			// initialized (the tenant INITIAL_ACTIVE override never
			// reaches the DO env).
			await this.ensureStorageInitialized();
			await this.storage!.setActive(false);
		}
		if (this.storageInitialized) {
			if (
				this.accountIdentity?.did !== identity.did ||
				this.accountIdentity?.signingKey !== identity.signingKey
			) {
				throw new Error("Account Durable Object identity cannot be changed");
			}
			return;
		}

		await this.ctx.blockConcurrencyWhile(async () => {
			if (this.storageInitialized) {
				if (
					this.accountIdentity?.did !== identity.did ||
					this.accountIdentity?.signingKey !== identity.signingKey
				) {
					throw new Error("Account Durable Object identity cannot be changed");
				}
				return;
			}

			const sql = this.ctx.storage.sql;
			sql.exec(`
				CREATE TABLE IF NOT EXISTS account_config (
					id INTEGER PRIMARY KEY CHECK (id = 1),
					sealed_identity TEXT NOT NULL,
					did TEXT
				)
			`);
			try {
				sql.exec("ALTER TABLE account_config ADD COLUMN did TEXT");
			} catch {
				// Column already exists.
			}
			const existing = sql
				.exec("SELECT sealed_identity FROM account_config WHERE id = 1")
				.toArray()[0];
			if (existing) {
				const sealed = existing.sealed_identity as string;
				const stored = JSON.parse(
					await openTenantData(
						this.env.ACCOUNT_ENCRYPTION_KEY ?? "",
						sealed,
						isLegacySealedData(sealed) ? undefined : identity.did,
					),
				) as AccountIdentity;
				if (
					stored.did !== identity.did ||
					stored.signingKey !== identity.signingKey
				) {
					throw new Error("Account Durable Object identity cannot be changed");
				}
				if (isLegacySealedData(sealed)) {
					sql.exec(
						"UPDATE account_config SET sealed_identity = ?, did = ? WHERE id = 1",
						await sealTenantData(
							this.env.ACCOUNT_ENCRYPTION_KEY ?? "",
							JSON.stringify(identity),
							identity.did,
						),
						identity.did,
					);
				}
			} else {
				sql.exec(
					"INSERT INTO account_config (id, sealed_identity, did) VALUES (1, ?, ?)",
					await sealTenantData(
						this.env.ACCOUNT_ENCRYPTION_KEY ?? "",
						JSON.stringify(identity),
						identity.did,
					),
					identity.did,
				);
			}
			this.accountIdentity = identity;
		});
	}

	/**
	 * Initialize the storage adapter. Called lazily on first storage access.
	 */
	private async ensureStorageInitialized(): Promise<void> {
		if (this.wiped) throw new Error("Account has been deleted");
		if (!this.storageInitialized) {
			await this.ctx.blockConcurrencyWhile(async () => {
				if (this.storageInitialized) return; // Double-check after acquiring lock

				this.ctx.storage.sql.exec(`
					CREATE TABLE IF NOT EXISTS account_config (
						id INTEGER PRIMARY KEY CHECK (id = 1),
						sealed_identity TEXT NOT NULL,
						did TEXT
					)
				`);
				try {
					this.ctx.storage.sql.exec(
						"ALTER TABLE account_config ADD COLUMN did TEXT",
					);
				} catch {
					// Column already exists.
				}
				const configRow = this.ctx.storage.sql
					.exec("SELECT sealed_identity, did FROM account_config WHERE id = 1")
					.toArray()[0];
				if (configRow) {
					const sealed = configRow.sealed_identity as string;
					const storedDid = (configRow.did as string) ?? undefined;
					this.accountIdentity = JSON.parse(
						await openTenantData(
							this.env.ACCOUNT_ENCRYPTION_KEY ?? "",
							sealed,
							isLegacySealedData(sealed) ? undefined : storedDid,
						),
					) as AccountIdentity;
					if (isLegacySealedData(sealed)) {
						// Migrate to AAD-bound v2 on first read.
						this.ctx.storage.sql.exec(
							"UPDATE account_config SET sealed_identity = ?, did = ? WHERE id = 1",
							await sealTenantData(
								this.env.ACCOUNT_ENCRYPTION_KEY ?? "",
								JSON.stringify(this.accountIdentity),
								this.accountIdentity.did,
							),
							this.accountIdentity.did,
						);
					}
				} else if (this.accountIdentity) {
					// configured in-memory by configureAccount
				} else if (this.env.DID && this.env.SIGNING_KEY) {
					this.accountIdentity = {
						did: this.env.DID,
						signingKey: this.env.SIGNING_KEY,
					};
				} else {
					throw new Error(
						"Account Durable Object must be configured before use",
					);
				}

				// Determine initial active state from env var (default true for new accounts)
				const initialActive =
					this.accountIdentity.initialActive ??
					(this.env.INITIAL_ACTIVE === undefined ||
						this.env.INITIAL_ACTIVE === "true" ||
						this.env.INITIAL_ACTIVE === "1");

				this.storage = new SqliteRepoStorage(this.ctx.storage.sql);
				this.storage.initSchema(initialActive);
				this.accountStore = new AccountStore(this.ctx.storage.sql);
				this.accountStore.initSchema();
				this.oauthStorage = new SqliteOAuthStorage(this.ctx.storage.sql, (fn) =>
					this.ctx.storage.transactionSync(fn),
				);
				this.oauthStorage.initSchema();
				this.sequencer = new Sequencer(this.ctx.storage.sql, (fn) =>
					this.ctx.storage.transactionSync(fn),
				);
				this.firehose = new Firehose(this.sequencer, () =>
					this.ctx.getWebSockets(),
				);
				this.engine = new RepoEngine({
					storage: this.storage,
					sequencer: this.sequencer,
					did: this.accountIdentity.did,
					signingKey: this.accountIdentity.signingKey,
					lock: (fn) => this.ctx.blockConcurrencyWhile(fn),
					broadcast: (event) => this.broadcastEvent(event),
				});
				this.repoFacet = new RepoFacet(this.engine, this.storage);
				this.storageInitialized = true;

				// Run cleanup on initialization
				this.runCleanup();

				// Schedule periodic cleanup (run every 24 hours)
				const currentAlarm = await this.ctx.storage.getAlarm();
				if (currentAlarm === null) {
					await this.ctx.storage.setAlarm(Date.now() + 86400000); // 24 hours
				}
			});
		}
	}

	/**
	 * Run cleanup on storage to remove expired entries
	 */
	private runCleanup(): void {
		if (this.accountStore) {
			this.accountStore.cleanupPasskeyTokens();
			this.accountStore.cleanupSessions();
		}
		if (this.oauthStorage) {
			this.oauthStorage.cleanup();
		}
	}

	/**
	 * Alarm handler for periodic cleanup
	 * Called by Cloudflare Workers when the alarm fires
	 */
	override async alarm(): Promise<void> {
		await this.ensureStorageInitialized();
		if (this.env.MULTI_TENANT === "true") {
			try {
				await this.forwardFirehoseEvents();
			} catch (error) {
				console.error("Firehose forward retry failed:", error);
				await this.ctx.storage.setAlarm(Date.now() + 300_000);
				return;
			}
		}

		// Run cleanup
		this.runCleanup();
		if (this.env.BLOBS && this.accountIdentity) {
			try {
				await sweepStagedBlobs(this.env.BLOBS, this.accountIdentity.did);
			} catch (error) {
				console.error("Staged blob sweep failed:", error);
			}
		}
		if (this.sequencer) {
			// Only prune events already forwarded to the aggregator
			// (single-account mode: watermark is unbounded).
			const maxPrune =
				this.env.MULTI_TENANT === "true"
					? this.forwardedWatermark()
					: undefined;
			await this.sequencer.pruneOldEvents(10000, maxPrune);
		}

		// Schedule next cleanup in 24 hours
		await this.ctx.storage.setAlarm(Date.now() + 86400000);
	}

	/**
	 * Broadcast a locally sequenced event. In multi-tenant mode the event
	 * is forwarded to the tenant directory aggregator, which assigns the
	 * global seq and serves relays. Forwarding failures never fail the
	 * write that produced the event: the event stays in the local log and
	 * is retried via alarm / aggregator sync (dedupe makes retry safe).
	 */
	private async broadcastEvent(event: {
		seq: number;
		type: string;
	}): Promise<void> {
		if (this.env.MULTI_TENANT !== "true" || !this.env.TENANTS) {
			await this.firehose!.broadcast(event as never);
			return;
		}
		try {
			await this.forwardFirehoseEvents();
		} catch (error) {
			console.error("Firehose forward failed, will retry:", error);
			await this.ctx.storage.setAlarm(Date.now() + 60_000);
		}
	}

	private forwardedWatermark(): number {
		this.ctx.storage.sql.exec(
			`CREATE TABLE IF NOT EXISTS firehose_forward (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				watermark INTEGER NOT NULL DEFAULT 0
			)`,
		);
		const row = this.ctx.storage.sql
			.exec("SELECT watermark FROM firehose_forward WHERE id = 1")
			.toArray()[0];
		return (row?.watermark as number) ?? 0;
	}

	private setForwardedWatermark(seq: number): void {
		this.ctx.storage.sql.exec(
			`INSERT INTO firehose_forward (id, watermark) VALUES (1, ?)
			 ON CONFLICT(id) DO UPDATE SET watermark = excluded.watermark`,
			seq,
		);
	}

	/** Forward every locally sequenced event past the watermark, in order. */
	async forwardFirehoseEvents(): Promise<number> {
		const run = this.forwardQueue.then(
			() => this.forwardFirehoseEventsLocked(),
			() => this.forwardFirehoseEventsLocked(),
		);
		this.forwardQueue = run.then(
			() => undefined,
			() => undefined,
		);
		return run;
	}

	private async forwardFirehoseEventsLocked(): Promise<number> {
		await this.ensureStorageInitialized();
		if (!this.env.TENANTS || !this.accountIdentity) return 0;
		const directory = this.env.TENANTS.get(
			this.env.TENANTS.idFromName("directory"),
		);
		let cursor = this.forwardedWatermark();
		let forwarded = 0;
		for (;;) {
			const batch = this.sequencer!.getEventPayloadsSince(cursor, 200);
			if (batch.length === 0) break;
			for (const item of batch) {
				await directory.ingestFirehoseEvent(
					this.accountIdentity.did,
					item.seq,
					item.type,
					item.payload,
				);
				cursor = item.seq;
				this.setForwardedWatermark(cursor);
				forwarded++;
			}
			if (batch.length < 200) break;
		}
		return forwarded;
	}

	/** Close firehose WebSockets (forces relays to reconnect). */
	async closeFirehoseSockets(): Promise<number> {
		const sockets = this.ctx.getWebSockets();
		for (const ws of sockets) {
			try {
				ws.close(1012, "service restart");
			} catch {}
		}
		return sockets.length;
	}

	/**
	 * Irreversibly delete all account data in this DO (repo, OAuth,
	 * passkeys, firehose log, identity config). Idempotent.
	 */
	async wipeAllData(): Promise<void> {
		// Block racing requests first: new RPCs fail in
		// ensureStorageInitialized, in-flight repo writes fail in the
		// engine write lock, so nothing recreates tables after deleteAll.
		this.wiped = true;
		this.engine?.markWiped();
		await this.closeFirehoseSockets();
		await this.ctx.blockConcurrencyWhile(async () => {
			await this.ctx.storage.deleteAlarm();
			await this.ctx.storage.deleteAll();
		});
		this.storage = null;
		this.accountStore = null;
		this.oauthStorage = null;
		this.sequencer = null;
		this.firehose = null;
		this.engine = null;
		this.repoFacet = null;
		this.storageInitialized = false;
		this.accountIdentity = null;
	}

	/** Export locally sequenced events for aggregator catch-up sync. */
	async exportFirehoseEvents(
		afterSeq: number,
		limit = 200,
	): Promise<Array<{ seq: number; type: string; payload: Uint8Array }>> {
		await this.ensureStorageInitialized();
		return this.sequencer!.getEventPayloadsSince(
			afterSeq,
			Math.min(Math.max(limit, 1), 500),
		);
	}

	/**
	 * Get the storage adapter for direct access (used by tests and internal operations).
	 */
	async getStorage(): Promise<SqliteRepoStorage> {
		await this.ensureStorageInitialized();
		return this.storage!;
	}

	/**
	 * Get the repo engine for repository operations.
	 */
	private async getEngine(): Promise<RepoEngine> {
		await this.ensureStorageInitialized();
		return this.engine!;
	}

	/**
	 * RPC facet: repository operations (records, sync, migration, blobs).
	 */
	async repo(): Promise<RepoFacet> {
		await this.ensureStorageInitialized();
		return this.repoFacet!;
	}

	/**
	 * RPC facet: person-account data (passkeys, app passwords, preferences, email).
	 */
	async account(): Promise<AccountStore> {
		await this.ensureStorageInitialized();
		return this.accountStore!;
	}

	/**
	 * RPC facet: OAuth storage (codes, tokens, clients, PAR, nonces,
	 * permission sets, WebAuthn challenges).
	 */
	async authStore(): Promise<SqliteOAuthStorage> {
		await this.ensureStorageInitialized();
		return this.oauthStorage!;
	}

	/**
	 * Get the Repo instance for repository operations.
	 */
	async getRepo(): Promise<Repo> {
		const engine = await this.getEngine();
		return engine.getRepo();
	}

	/**
	 * RPC method: Health check - verifies storage is accessible
	 */
	async healthCheck(): Promise<{ ok: true }> {
		this.ctx.storage.sql.exec("SELECT 1").toArray();
		return { ok: true };
	}

	/**
	 * Storage and record counts for the admin dashboard. Everything here is
	 * metadata; no record contents, secrets or session tokens are returned.
	 */
	async getSystemStats(): Promise<{
		databaseSize: number;
		counts: Record<string, number>;
	}> {
		const sql = this.ctx.storage.sql;
		const raw = sql as unknown as {
			databaseSize?: number;
			database_size?: number;
		};
		const databaseSize = raw.databaseSize ?? raw.database_size ?? 0;
		const tables = [
			"record",
			"block",
			"blob",
			"firehose_events",
			"sessions",
			"app_passwords",
			"passkeys",
			"preferences",
			"space",
			"space_record",
		];
		const counts: Record<string, number> = {};
		for (const table of tables) {
			try {
				const exists = sql
					.exec(
						"SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
						table,
					)
					.toArray();
				if (exists.length === 0) continue;
				const row = sql.exec(`SELECT COUNT(*) AS n FROM ${table}`).toArray()[0];
				counts[table] = Number(row?.n ?? 0);
			} catch {
				// A table may not exist on older DO schema versions; skip it.
			}
		}
		return { databaseSize, counts };
	}

	/**
	 * RPC method: Firehose status - returns subscriber count and latest sequence
	 */
	async getFirehoseStatus(): Promise<{
		subscribers: Array<{
			connectedAt: number;
			cursor: number;
			ip: string | null;
		}>;
		latestSeq: number | null;
	}> {
		const sockets = this.ctx.getWebSockets();
		await this.ensureStorageInitialized();
		const seq = this.sequencer!.getLatestSeq();
		return {
			subscribers: sockets.map((ws) => {
				const attachment = ws.deserializeAttachment() as {
					cursor: number;
					connectedAt: number;
					ip: string | null;
				};
				return {
					connectedAt: attachment.connectedAt,
					cursor: attachment.cursor,
					ip: attachment.ip ?? null,
				};
			}),
			latestSeq: seq || null,
		};
	}

	/**
	 * Handle streaming getRepo via fetch (not RPC, to enable streaming response).
	 */
	private async handleGetRepo(): Promise<Response> {
		const storage = await this.getStorage();
		return getRepoCar(this.ctx.storage.sql, storage);
	}

	/**
	 * Handle WebSocket upgrade for firehose (subscribeRepos).
	 */
	async handleFirehoseUpgrade(request: Request): Promise<Response> {
		await this.ensureStorageInitialized();

		const url = new URL(request.url);
		const cursorParam = url.searchParams.get("cursor");
		if (cursorParam !== null && !/^\d+$/.test(cursorParam)) {
			return Response.json(
				{ error: "InvalidRequest", message: "Invalid cursor" },
				{ status: 400 },
			);
		}
		const cursor = cursorParam ? Number(cursorParam) : null;

		// Create WebSocket pair
		const pair = new WebSocketPair();
		const client = pair[0];
		const server = pair[1];

		// Accept with hibernation
		this.ctx.acceptWebSocket(server);

		// Store cursor and client metadata in attachment
		server.serializeAttachment({
			cursor: cursor ?? 0,
			connectedAt: Date.now(),
			ip: request.headers.get("CF-Connecting-IP") ?? null,
		});

		// Backfill if cursor provided
		if (cursor !== null) {
			await this.firehose!.backfill(server, cursor);
		}

		return new Response(null, {
			status: 101,
			webSocket: client,
		});
	}

	/**
	 * WebSocket message handler (hibernation API).
	 */
	override webSocketMessage(
		_ws: WebSocket,
		_message: string | ArrayBuffer,
	): void {
		// Firehose is server-push only, ignore client messages
	}

	/**
	 * WebSocket close handler (hibernation API).
	 */
	override webSocketClose(
		_ws: WebSocket,
		_code: number,
		_reason: string,
		_wasClean: boolean,
	): void {
		// Cleanup handled automatically by hibernation API
	}

	/**
	 * WebSocket error handler (hibernation API).
	 */
	override webSocketError(_ws: WebSocket, error: Error): void {
		console.error("WebSocket error:", error);
	}

	/**
	 * HTTP fetch handler for WebSocket upgrades and streaming responses.
	 * Used instead of RPC when the response can't be serialized (WebSocket)
	 * or when streaming is needed to avoid buffering large payloads (getRepo).
	 */
	override async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname === "/xrpc/com.atproto.sync.subscribeRepos") {
			return this.handleFirehoseUpgrade(request);
		}
		if (url.pathname === "/xrpc/com.atproto.sync.getRepo") {
			return this.handleGetRepo();
		}

		// All other requests should use RPC methods, not fetch
		return new Response("Method not allowed", { status: 405 });
	}
}
